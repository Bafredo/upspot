package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/control"
	"upspot/internal/execx"
	"upspot/internal/hotspot"
	"upspot/internal/netfilter"
	"upspot/internal/notify"
	"upspot/internal/packet"
	"upspot/internal/qos"
)

// RunOptions holds optional daemon runtime metadata such as the source config file path.
type RunOptions struct {
	ConfigPath string
}

// Run starts the hotspot, initializes netfilter/QoS/control IPC, runs passive OS detection
// & enforcement, and cleans up gracefully when ctx is cancelled.
func Run(ctx context.Context, runner execx.Runner, cfg config.Config, logOut io.Writer, opts ...RunOptions) error {
	if logOut == nil {
		logOut = os.Stdout
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}

	var configPath string
	if len(opts) > 0 {
		configPath = opts[0].ConfigPath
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
	shaper := qos.NewShaper(runner, info.HotspotIface)

	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shaper.Cleanup(cleanCtx)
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
	authUID := control.AuthorizedUIDFromEnv()
	notifier := notify.New(cfg.State.Notifications, authUID)

	var mu sync.RWMutex
	curCfg := cfg
	curInfo := info
	seenClients := make(map[string]bool)
	reconcileCh := make(chan struct{}, 1)
	triggerReconcile := func() {
		select {
		case reconcileCh <- struct{}{}:
		default:
		}
	}

	// Start authenticated Unix control socket for zero-drop hot reload, kick, block, pause.
	ctl := &controller{
		ctx:        ctx,
		runner:     runner,
		logOut:     logOut,
		configPath: configPath,
		mu:         &mu,
		cfg:        &curCfg,
		info:       &curInfo,
		tracker:    tracker,
		reconcile:  triggerReconcile,
	}
	srv := control.NewServer(cfg.State.Dir, authUID, ctl)
	go func() {
		if err := srv.StartWithPeerAuth(ctx); err != nil && ctx.Err() == nil {
			fmt.Fprintf(logOut, "[upspot] warning: control socket error: %v\n", err)
		}
	}()

	if _, err := eng.Sync(ctx, netfilter.BuildPlan(eng.Driver(), curInfo.HotspotIface, curInfo.SubnetCIDR, curCfg.TTL, nil)); err != nil {
		return fmt.Errorf("initial netfilter sync: %w", err)
	}

	if cfg.TTL.SnifferEnabled {
		sniffer := packet.NewSniffer(curInfo.HotspotIface, func(obs packet.Observation) {
			tracker.IngestObservation(obs)
		})
		go func() {
			if err := sniffer.Start(ctx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(logOut, "[upspot] warning: passive sniffer disabled (%v); falling back to lease/neighbor polling\n", err)
			}
		}()
	}

	buildState := func(snap []clients.Client) State {
		mu.RLock()
		cCopy := curCfg
		iCopy := curInfo
		mu.RUnlock()
		return State{
			PID:             os.Getpid(),
			StartedAt:       startedAt,
			UpdatedAt:       time.Now(),
			Driver:          eng.Driver(),
			Hotspot:         iCopy,
			Downstream:      cCopy.TTL.Downstream,
			Upstream:        cCopy.TTL.Upstream,
			PreserveTTL1:    cCopy.TTL.PreserveTTL1,
			MaxClients:      cCopy.Hotspot.MaxClients,
			MACFilterMode:   cCopy.Hotspot.MACFilterMode,
			ClientIsolation: cCopy.Hotspot.ClientIsolation,
			PausedMACs:      slices.Clone(cCopy.TTL.PausedMACs),
			Clients:         snap,
		}
	}

	var lastAccessHash string
	pollAndSync := func() {
		mu.RLock()
		cCopy := curCfg
		iCopy := curInfo
		mu.RUnlock()

		// 1. Upstream Wi-Fi channel watchdog (keeps concurrent ap0 synced if STA roams).
		if iCopy.ConcurrentAP && iCopy.BaseIface != "" && iCopy.FreqMHz > 0 {
			if _, staCh, staFreq, err := hotspot.DetectWiFiChannel(ctx, runner, iCopy.BaseIface); err == nil && staFreq > 0 && staFreq != iCopy.FreqMHz {
				fmt.Fprintf(logOut, "[upspot] upstream Wi-Fi shifted to ch %d (%d MHz); resyncing concurrent AP...\n", staCh, staFreq)
				if newInfo, err := mgr.RestartConcurrentAP(ctx); err == nil {
					mu.Lock()
					curInfo = newInfo
					iCopy = newInfo
					mu.Unlock()
				} else {
					fmt.Fprintf(logOut, "[upspot] warning: AP channel resync failed: %v\n", err)
				}
			}
		}

		// 2. Poll connected leases/neighbors/stations & prune stale.
		tracker.PollSystemSources(ctx, runner, iCopy.HotspotIface, iCopy.LeaseFile)
		tracker.PruneStale(time.Duration(cCopy.TTL.ClientStaleSec) * time.Second)

		// 3. Enforce MAC allowlist/blocklist and max_clients at AP station level.
		enforceStationPolicies(ctx, runner, iCopy.HotspotIface, cCopy.Hotspot, notifier)

		tracker.UpdatePolicyFlags(cCopy.Hotspot, cCopy.TTL)
		snap := tracker.Snapshot()

		// Notify on newly discovered devices.
		for _, c := range snap {
			if !seenClients[c.MAC] {
				seenClients[c.MAC] = true
				name := c.Hostname
				if name == "" {
					name = c.IPv4
				}
				if name == "" {
					name = c.MAC
				}
				notifier.Send("join:"+c.MAC, "Device Connected to Upspot",
					fmt.Sprintf("%s (%s) · TTL %s/%s", name, c.Classification.OS, c.Downstream.Op, c.Upstream.Op),
					30*time.Second)
			}
		}

		// 4. Sync netfilter TTL/HL rules.
		plan := netfilter.BuildPlan(eng.Driver(), iCopy.HotspotIface, iCopy.SubnetCIDR, cCopy.TTL, snap)
		if changed, err := eng.Sync(ctx, plan); err != nil {
			fmt.Fprintf(logOut, "[upspot] netfilter sync error: %v\n", err)
		} else if changed {
			fmt.Fprintf(logOut, "[upspot] synced TTL rules for %d client(s)\n", len(snap))
		}

		// 5. Sync access rules (client isolation, MAC filter, paused MACs/IPs).
		var pausedIPs []string
		for _, c := range snap {
			if c.Paused && c.IPv4 != "" {
				pausedIPs = append(pausedIPs, c.IPv4)
			}
		}
		accHash := fmt.Sprintf("%s|%s|%v|%s|%v|%v|%v|%v",
			iCopy.HotspotIface, iCopy.Upstream, cCopy.Hotspot.ClientIsolation, cCopy.Hotspot.MACFilterMode,
			cCopy.Hotspot.MACAllowlist, cCopy.Hotspot.MACBlocklist, cCopy.TTL.PausedMACs, pausedIPs)
		if accHash != lastAccessHash {
			if err := hotspot.SyncAccessRules(ctx, runner, iCopy.HotspotIface, iCopy.Upstream, cCopy.Hotspot, cCopy.TTL.PausedMACs, pausedIPs); err != nil {
				fmt.Fprintf(logOut, "[upspot] access firewall sync error: %v\n", err)
			} else {
				lastAccessHash = accHash
			}
		}

		// 6. Sync QoS rate caps via tc.
		if err := shaper.Sync(ctx, cCopy.Hotspot, cCopy.TTL, snap); err != nil {
			fmt.Fprintf(logOut, "[upspot] qos sync warning: %v\n", err)
		}

		// 7. Read live firewall counters and persist state.json.
		down, up := eng.ReadCounters(ctx)
		tracker.UpdateCounters(down, up)
		_ = WriteState(cCopy.State.Dir, buildState(tracker.Snapshot()))
	}

	pollAndSync()
	ticker := time.NewTicker(time.Duration(cfg.TTL.PollIntervalSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(logOut, "\n[upspot] shutting down and cleaning up hotspot & firewall rules...")
			return nil
		case <-reconcileCh:
			pollAndSync()
		case <-ticker.C:
			pollAndSync()
		}
	}
}

func enforceStationPolicies(ctx context.Context, runner execx.Runner, apIface string, hsCfg config.HotspotConfig, notifier *notify.Notifier) {
	if hsCfg.MACFilterMode == config.MACFilterDisabled && hsCfg.MaxClients <= 0 {
		return
	}
	res, err := runner.Run(ctx, "iw", "dev", apIface, "station", "dump")
	if err != nil {
		return
	}
	macs := clients.ParseIWStationDump(res.Stdout)
	var allowed []string
	for _, mac := range macs {
		switch hsCfg.MACFilterMode {
		case config.MACFilterBlocklist:
			if slices.Contains(hsCfg.MACBlocklist, mac) {
				_ = hotspot.KickStation(ctx, runner, apIface, mac)
				notifier.Send("block:"+mac, "Blocked Device Rejected", mac+" is on the MAC blocklist", 30*time.Second)
				continue
			}
		case config.MACFilterAllowlist:
			if !slices.Contains(hsCfg.MACAllowlist, mac) {
				_ = hotspot.KickStation(ctx, runner, apIface, mac)
				notifier.Send("allow:"+mac, "Unauthorized Device Rejected", mac+" is not in MAC allowlist", 30*time.Second)
				continue
			}
		}
		allowed = append(allowed, mac)
	}
	if hsCfg.MaxClients > 0 && len(allowed) > hsCfg.MaxClients {
		for _, extra := range allowed[hsCfg.MaxClients:] {
			_ = hotspot.KickStation(ctx, runner, apIface, extra)
			notifier.Send("cap:"+extra, "Max Devices Reached", fmt.Sprintf("Disconnected %s (limit %d)", extra, hsCfg.MaxClients), 15*time.Second)
		}
	}
}

type controller struct {
	ctx        context.Context
	runner     execx.Runner
	logOut     io.Writer
	configPath string
	mu         *sync.RWMutex
	cfg        *config.Config
	info       *hotspot.RuntimeInfo
	tracker    *clients.Tracker
	reconcile  func()
}

func (c *controller) ReloadConfig(newCfg *config.Config) (control.ReloadResponse, error) {
	var loaded config.Config
	if newCfg != nil {
		loaded = *newCfg
	} else if c.configPath != "" {
		var err error
		loaded, err = config.Load(c.configPath)
		if err != nil {
			return control.ReloadResponse{}, err
		}
	} else {
		return control.ReloadResponse{}, fmt.Errorf("no config payload or config path available")
	}

	loaded.Normalize()
	if err := loaded.Validate(); err != nil {
		return control.ReloadResponse{}, err
	}

	c.mu.Lock()
	old := *c.cfg
	restartNeeded := old.Hotspot.SSID != loaded.Hotspot.SSID ||
		old.Hotspot.Password != loaded.Hotspot.Password ||
		old.Hotspot.Channel != loaded.Hotspot.Channel ||
		old.Hotspot.Band != loaded.Hotspot.Band ||
		old.Hotspot.SubnetCIDR != loaded.Hotspot.SubnetCIDR ||
		old.Hotspot.GatewayIP != loaded.Hotspot.GatewayIP ||
		!slices.Equal(old.Hotspot.DNSServers, loaded.Hotspot.DNSServers)
	*c.cfg = loaded
	c.mu.Unlock()

	c.tracker.UpdateConfig(loaded.TTL)
	if c.configPath != "" {
		_ = config.Save(c.configPath, loaded)
	}
	c.reconcile()

	msg := "Hot-reloaded TTL, MAC filter, isolation, and QoS rules live."
	if restartNeeded {
		msg = "Hot-reloaded live rules; SSID/channel/DNS/subnet changes require AP restart."
	}
	fmt.Fprintf(c.logOut, "[upspot] %s\n", msg)
	return control.ReloadResponse{
		OK:              true,
		RestartRequired: restartNeeded,
		Message:         msg,
	}, nil
}

func (c *controller) KickMAC(mac string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if _, err := net.ParseMAC(mac); err != nil {
		return fmt.Errorf("invalid MAC %q: %w", mac, err)
	}
	c.mu.RLock()
	apIface := c.info.HotspotIface
	c.mu.RUnlock()
	if err := hotspot.KickStation(c.ctx, c.runner, apIface, mac); err != nil {
		return err
	}
	fmt.Fprintf(c.logOut, "[upspot] kicked station %s from %s\n", mac, apIface)
	return nil
}

func (c *controller) BlockMAC(mac string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if _, err := net.ParseMAC(mac); err != nil {
		return fmt.Errorf("invalid MAC %q: %w", mac, err)
	}
	c.mu.Lock()
	if c.cfg.Hotspot.MACFilterMode == config.MACFilterDisabled {
		c.cfg.Hotspot.MACFilterMode = config.MACFilterBlocklist
	}
	if !slices.Contains(c.cfg.Hotspot.MACBlocklist, mac) {
		c.cfg.Hotspot.MACBlocklist = append(c.cfg.Hotspot.MACBlocklist, mac)
	}
	c.cfg.Normalize()
	apIface := c.info.HotspotIface
	snapshot := *c.cfg
	c.mu.Unlock()

	if c.configPath != "" {
		_ = config.Save(c.configPath, snapshot)
	}
	_ = hotspot.KickStation(c.ctx, c.runner, apIface, mac)
	c.reconcile()
	fmt.Fprintf(c.logOut, "[upspot] blocked MAC %s\n", mac)
	return nil
}

func (c *controller) UnblockMAC(mac string) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	c.mu.Lock()
	c.cfg.Hotspot.MACBlocklist = slices.DeleteFunc(c.cfg.Hotspot.MACBlocklist, func(m string) bool { return m == mac })
	c.cfg.Normalize()
	snapshot := *c.cfg
	c.mu.Unlock()

	if c.configPath != "" {
		_ = config.Save(c.configPath, snapshot)
	}
	c.reconcile()
	fmt.Fprintf(c.logOut, "[upspot] unblocked MAC %s\n", mac)
	return nil
}

func (c *controller) SetPaused(mac string, paused bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if _, err := net.ParseMAC(mac); err != nil {
		return fmt.Errorf("invalid MAC %q: %w", mac, err)
	}
	c.mu.Lock()
	if paused {
		if !slices.Contains(c.cfg.TTL.PausedMACs, mac) {
			c.cfg.TTL.PausedMACs = append(c.cfg.TTL.PausedMACs, mac)
		}
	} else {
		c.cfg.TTL.PausedMACs = slices.DeleteFunc(c.cfg.TTL.PausedMACs, func(m string) bool { return m == mac })
	}
	c.cfg.Normalize()
	snapshot := *c.cfg
	c.mu.Unlock()

	if c.configPath != "" {
		_ = config.Save(c.configPath, snapshot)
	}
	c.reconcile()
	fmt.Fprintf(c.logOut, "[upspot] set paused=%v for %s\n", paused, mac)
	return nil
}

func (c *controller) SnapshotJSON() ([]byte, error) {
	c.mu.RLock()
	st := State{
		PID:             os.Getpid(),
		Driver:          config.DriverAuto,
		Hotspot:         *c.info,
		Downstream:      c.cfg.TTL.Downstream,
		Upstream:        c.cfg.TTL.Upstream,
		PreserveTTL1:    c.cfg.TTL.PreserveTTL1,
		MaxClients:      c.cfg.Hotspot.MaxClients,
		MACFilterMode:   c.cfg.Hotspot.MACFilterMode,
		ClientIsolation: c.cfg.Hotspot.ClientIsolation,
		PausedMACs:      slices.Clone(c.cfg.TTL.PausedMACs),
		Clients:         c.tracker.Snapshot(),
	}
	c.mu.RUnlock()
	return json.Marshal(st)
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
