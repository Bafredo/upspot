package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"upspot/internal/config"
	"upspot/internal/control"
	"upspot/internal/daemon"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
	"upspot/internal/hotspot"
	"upspot/internal/netfilter"
	"upspot/internal/qos"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	runner := execx.OSRunner{}

	var err error
	switch sub {
	case "start":
		err = cmdStart(runner, args)
	case "stop":
		err = cmdStop(runner, args)
	case "status":
		err = cmdStatus(args)
	case "doctor":
		err = cmdDoctor(runner, args)
	case "init":
		err = cmdInit(args)
	case "classify":
		err = cmdClassify(args)
	case "reload":
		err = cmdControlReload(args)
	case "kick", "block", "unblock", "pause", "unpause":
		err = cmdControlMAC(sub, args)
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", sub)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`Upspot - Linux Wi-Fi Hotspot with Configurable Per-Client TTL/Hop-Limit Control

Usage:
  upspot <command> [flags]

Commands:
  start      Start hotspot (or attach to existing AP) and run TTL/OS engine
  stop       Stop running Upspot daemon and clean up firewall/AP rules
  reload     Hot-reload TTL/MAC/isolation/QoS config on running daemon (no Wi-Fi drop)
  kick       Disconnect a client MAC immediately
  block      Add a client MAC to blocklist and disconnect it
  unblock    Remove a client MAC from blocklist
  pause      Pause internet forwarding for a client MAC
  unpause    Resume internet forwarding for a client MAC
  status     Show active hotspot status, detected client OSes, and TTL rules
  doctor     Check Wi-Fi AP support, kernel xt_HL/nf_tables, and dependencies
  init       Write an example upspot.json configuration file
  classify   Simulate OS detection and TTL resolution for given packet/DHCP signals

Run "upspot <command> -h" for command-specific flags.
`)
}

func cmdStart(runner execx.Runner, args []string) error {
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Path to upspot.json config file")
	backend := fs.String("backend", "", "Hotspot backend: auto|nmcli|hostapd|wpa_supplicant|attach")
	iface := fs.String("iface", "", "Wireless/hotspot interface (e.g. wlp0s20f3 or ap0)")
	upstream := fs.String("upstream", "", "Upstream internet interface (auto-detected if empty)")
	virtualAP := fs.Bool("virtual-ap", false, "Force virtual AP interface (ap0) for concurrent Wi-Fi + Hotspot")
	noAutoShareWiFi := fs.Bool("no-auto-share-wifi", false, "Do not auto-enable virtual AP when upstream is the same Wi-Fi card")
	ssid := fs.String("ssid", "", "Hotspot Wi-Fi SSID")
	password := fs.String("password", "", "Hotspot Wi-Fi WPA2 passphrase (8-63 chars)")
	band := fs.String("band", "", "Wi-Fi band: bg (2.4GHz) or a (5GHz)")
	channel := fs.Int("channel", 0, "Wi-Fi channel")

	bothMode := fs.String("mode", "", "Set TTL mode for BOTH directions: increment|os-match|fixed|passthrough")
	downMode := fs.String("down-mode", "", "Downstream (returning to client) TTL mode")
	downInc := fs.Int("down-inc", 0, "Downstream TTL increment value (when mode=increment)")
	downTTL := fs.Int("down-ttl", 0, "Downstream fixed TTL (when mode=fixed)")
	downOffset := fs.Int("down-offset", 0, "Downstream TTL offset added to OS/fixed TTL")

	upMode := fs.String("up-mode", "", "Upstream (from client to internet) TTL mode")
	upInc := fs.Int("up-inc", 0, "Upstream TTL increment value (when mode=increment)")
	upTTL := fs.Int("up-ttl", 0, "Upstream fixed TTL (when mode=fixed)")
	upOffset := fs.Int("up-offset", 0, "Upstream TTL offset added to OS/fixed TTL")

	wellAccepted := fs.String("well-accepted", "", "Comma-separated well-accepted OS TTLs (e.g. 64,128,255)")
	snap := fs.String("snap", "", "Snap strategy for unknown TTLs: nearest|ceil|floor")
	fallbackTTL := fs.Int("fallback-ttl", 0, "Fallback TTL when client OS cannot be determined")
	driver := fs.String("driver", "", "Netfilter driver: auto|iptables|nft")
	noPreserveTTL1 := fs.Bool("no-preserve-ttl1", false, "Do not bump TTL=1 packets in PREROUTING")
	noIPv6 := fs.Bool("no-ipv6", false, "Disable IPv6 Hop Limit rules")
	stateDir := fs.String("state-dir", "", "Directory for runtime state (default /run/upspot)")
	detach := fs.Bool("detach", false, "Run hotspot daemon in background and exit once initialized")
	replace := fs.Bool("replace", false, "Stop any running Upspot instance before starting")

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.Default()
	if *cfgPath != "" {
		var err error
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	}

	if *backend != "" {
		cfg.Hotspot.Backend = config.HotspotBackend(*backend)
	}
	if *iface != "" {
		cfg.Hotspot.Interface = *iface
	}
	if *upstream != "" {
		cfg.Hotspot.Upstream = *upstream
	}
	if *virtualAP {
		cfg.Hotspot.VirtualAP = true
	}
	if *noAutoShareWiFi {
		cfg.Hotspot.AutoShareWiFi = false
	}
	if *ssid != "" {
		cfg.Hotspot.SSID = *ssid
	}
	if *password != "" {
		cfg.Hotspot.Password = *password
	}
	if *band != "" {
		cfg.Hotspot.Band = *band
	}
	if *channel > 0 {
		cfg.Hotspot.Channel = *channel
	}

	if *bothMode != "" {
		cfg.TTL.Downstream.Mode = config.TTLMode(*bothMode)
		cfg.TTL.Upstream.Mode = config.TTLMode(*bothMode)
	}
	if *downMode != "" {
		cfg.TTL.Downstream.Mode = config.TTLMode(*downMode)
	}
	if *downInc > 0 {
		cfg.TTL.Downstream.IncrementValue = *downInc
	}
	if *downTTL > 0 {
		cfg.TTL.Downstream.FixedTTL = *downTTL
	}
	if *downOffset != 0 {
		cfg.TTL.Downstream.TTLOffset = *downOffset
	}

	if *upMode != "" {
		cfg.TTL.Upstream.Mode = config.TTLMode(*upMode)
	}
	if *upInc > 0 {
		cfg.TTL.Upstream.IncrementValue = *upInc
	}
	if *upTTL > 0 {
		cfg.TTL.Upstream.FixedTTL = *upTTL
	}
	if *upOffset != 0 {
		cfg.TTL.Upstream.TTLOffset = *upOffset
	}

	if *wellAccepted != "" {
		parsed, err := parseIntCSV(*wellAccepted)
		if err != nil {
			return fmt.Errorf("invalid -well-accepted: %w", err)
		}
		cfg.TTL.WellAcceptedTTLs = parsed
	}
	if *snap != "" {
		cfg.TTL.SnapStrategy = config.SnapStrategy(*snap)
	}
	if *fallbackTTL > 0 {
		cfg.TTL.FallbackTTL = *fallbackTTL
	}
	if *driver != "" {
		cfg.TTL.Driver = config.NetfilterDriver(*driver)
	}
	if *noPreserveTTL1 {
		cfg.TTL.PreserveTTL1 = false
	}
	if *noIPv6 {
		cfg.TTL.IPv6 = false
	}
	if *stateDir != "" {
		cfg.State.Dir = *stateDir
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "warning: upspot start typically requires root/sudo for hotspot and netfilter operations")
	}

	if *replace {
		_ = cmdStop(runner, []string{"-force", "-state-dir", cfg.State.Dir})
		time.Sleep(450 * time.Millisecond)
	}

	if *detach {
		return startDetached(args, cfg.State.Dir)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return daemon.Run(ctx, runner, cfg, os.Stdout, daemon.RunOptions{ConfigPath: *cfgPath})
}

func startDetached(origArgs []string, stateDir string) error {
	if stateDir == "" {
		stateDir = "/run/upspot"
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("create state dir %s: %w", stateDir, err)
	}
	logPath := filepath.Join(stateDir, "upspot.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", logPath, err)
	}
	defer logFile.Close()

	// Strip -detach / --detach / -replace / --replace when spawning child daemon process.
	childArgs := []string{"start"}
	for _, a := range origArgs {
		if a == "-detach" || a == "--detach" || strings.HasPrefix(a, "-detach=") || strings.HasPrefix(a, "--detach=") ||
			a == "-replace" || a == "--replace" || strings.HasPrefix(a, "-replace=") || strings.HasPrefix(a, "--replace=") {
			continue
		}
		childArgs = append(childArgs, a)
	}

	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	cmd := exec.Command(exe, childArgs...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn detached daemon: %w", err)
	}

	// Wait up to 8s for state.json to appear or for child to exit with an error.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := daemon.ReadState(stateDir); err == nil && st.PID == cmd.Process.Pid {
			fmt.Printf("Upspot started in background (PID %d, SSID %q, iface %s)\n",
				st.PID, st.Hotspot.SSID, st.Hotspot.HotspotIface)
			return nil
		}
		var ws syscall.WaitStatus
		wpid, _ := syscall.Wait4(cmd.Process.Pid, &ws, syscall.WNOHANG, nil)
		if wpid == cmd.Process.Pid {
			out, _ := os.ReadFile(logPath)
			return fmt.Errorf("upspot exited early: %s", strings.TrimSpace(string(out)))
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for upspot to initialize (see %s)", logPath)
}

func cmdStop(runner execx.Runner, args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "/run/upspot", "Directory containing Upspot runtime state")
	force := fs.Bool("force", false, "Force cleanup of netfilter chains and nmcli hotspot even if no daemon PID is active")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := daemon.ReadState(*stateDir)
	if err == nil && st.PID > 0 {
		proc, findErr := os.FindProcess(st.PID)
		if findErr == nil {
			if sigErr := proc.Signal(syscall.SIGTERM); sigErr == nil {
				fmt.Printf("Sent SIGTERM to upspot (PID %d), waiting for cleanup...\n", st.PID)
				deadline := time.Now().Add(6 * time.Second)
				for time.Now().Before(deadline) {
					if err := proc.Signal(syscall.Signal(0)); err != nil {
						fmt.Println("Upspot stopped cleanly.")
						return nil
					}
					time.Sleep(200 * time.Millisecond)
				}
				_ = proc.Signal(syscall.SIGKILL)
			}
		}
	} else if !*force && errors.Is(err, os.ErrNotExist) {
		fmt.Println("No running Upspot state found. Use -force to clean up any leftover firewall/AP rules.")
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = netfilter.CleanupAll(ctx, runner)
	hotspot.CleanupHotspotFirewall(ctx, runner)
	qos.NewShaper(runner, "ap0").Cleanup(ctx)
	_, _ = runner.Run(ctx, "nmcli", "connection", "down", "upspot-hotspot")
	_, _ = runner.Run(ctx, "nmcli", "connection", "delete", "upspot-hotspot")
	_, _ = runner.Run(ctx, "nft", "delete", "table", "inet", "upspot_nat")
	_, _ = runner.Run(ctx, "iw", "dev", "ap0", "del")
	daemon.RemoveState(*stateDir)
	fmt.Println("Cleaned up Upspot netfilter and hotspot rules.")
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "/run/upspot", "Directory containing Upspot runtime state")
	jsonOut := fs.Bool("json", false, "Output status as JSON")
	watch := fs.Bool("watch", false, "Continuously refresh status every 2 seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}

	renderOnce := func() error {
		st, err := daemon.ReadState(*stateDir)
		if err != nil {
			return fmt.Errorf("upspot does not appear to be running (%w)", err)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		if *watch {
			fmt.Print("\033[H\033[2J")
		}
		printStatusText(st)
		return nil
	}

	if !*watch {
		return renderOnce()
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	for {
		if err := renderOnce(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(2 * time.Second):
		}
	}
}

func printStatusText(st daemon.State) {
	uptime := time.Since(st.StartedAt).Round(time.Second)
	fmt.Printf("Upspot Hotspot Status (PID %d, uptime %s)\n", st.PID, uptime)
	fmt.Printf("  SSID:       %s\n", st.Hotspot.SSID)
	fmt.Printf("  Backend:    %s | Interface: %s | Upstream: %s\n", st.Hotspot.Backend, st.Hotspot.HotspotIface, st.Hotspot.Upstream)
	fmt.Printf("  Subnet:     %s (gateway %s) | Netfilter: %s\n", st.Hotspot.SubnetCIDR, st.Hotspot.GatewayIP, st.Driver)
	fmt.Printf("  Downstream: %s (inc=%d fixed=%d offset=%d)\n", st.Downstream.Mode, st.Downstream.IncrementValue, st.Downstream.FixedTTL, st.Downstream.TTLOffset)
	fmt.Printf("  Upstream:   %s (inc=%d fixed=%d offset=%d)\n\n", st.Upstream.Mode, st.Upstream.IncrementValue, st.Upstream.FixedTTL, st.Upstream.TTLOffset)

	if len(st.Clients) == 0 {
		fmt.Println("No connected clients observed yet.")
		return
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tMAC\tHOSTNAME\tDETECTED OS\tOBS TTL\tDOWNSTREAM\tUPSTREAM\tPKTS (DOWN/UP)")
	for _, c := range st.Clients {
		ip := c.IPv4
		if ip == "" {
			ip = c.IPv6
		}
		if ip == "" {
			ip = "-"
		}
		host := c.Hostname
		if host == "" {
			host = "-"
		}
		obs := "-"
		if c.Signals.ObservedTTL > 0 {
			obs = strconv.Itoa(c.Signals.ObservedTTL)
		} else if c.Signals.ObservedHL > 0 {
			obs = fmt.Sprintf("v6:%d", c.Signals.ObservedHL)
		}
		osLabel := fmt.Sprintf("%s (%s)", c.Classification.OS, c.Classification.Confidence)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s:%d\t%s:%d\t%d / %d\n",
			ip, c.MAC, host, osLabel, obs,
			c.Downstream.Op, c.Downstream.Value,
			c.Upstream.Op, c.Upstream.Value,
			c.PacketsDown, c.PacketsUp)
	}
	_ = tw.Flush()
}

func cmdDoctor(runner execx.Runner, args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "Output diagnostics as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rep := hotspot.Doctor(ctx, runner)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Println("Upspot System Diagnostics:")
	fmt.Printf("  Running as root:       %v\n", rep.IsRoot)
	fmt.Printf("  Wi-Fi interfaces:      %v\n", rep.WiFiInterfaces)
	fmt.Printf("  Default upstream:      %s\n", rep.DefaultUpstream)
	fmt.Printf("  Supports AP mode:      %v (concurrent STA+AP: %v)\n", rep.SupportsAP, rep.SupportsComboAP)
	fmt.Printf("  Kernel xt_HL module:   %v\n", rep.HasXTModule)
	fmt.Printf("  IPv4/IPv6 forwarding:  %s / %s\n", rep.IPv4Forward, rep.IPv6Forward)
	fmt.Println("  Binaries:")
	for _, bin := range []string{"nmcli", "hostapd", "dnsmasq", "iptables", "ip6tables", "nft", "iw", "ip"} {
		fmt.Printf("    %-10s %v\n", bin+":", rep.Binaries[bin])
	}
	if len(rep.Recommendations) > 0 {
		fmt.Println("  Notes:")
		for _, rec := range rep.Recommendations {
			fmt.Printf("    - %s\n", rec)
		}
	}
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	outPath := fs.String("out", "upspot.json", "Destination config file path")
	force := fs.Bool("force", false, "Overwrite existing file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%s already exists (pass -force to overwrite)", *outPath)
		}
	}
	cfg := config.Default()
	if err := config.Save(*outPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Wrote default configuration to %s\n", *outPath)
	return nil
}

func cmdClassify(args []string) error {
	fs := flag.NewFlagSet("classify", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "Optional upspot.json config file")
	obsTTL := fs.Int("ttl", 0, "Observed IPv4 TTL from client")
	obsHL := fs.Int("hl", 0, "Observed IPv6 Hop Limit from client")
	mac := fs.String("mac", "", "Client MAC address")
	ip := fs.String("ip", "", "Client IP address")
	hostname := fs.String("hostname", "", "Client hostname")
	vendor := fs.String("dhcp-vendor", "", "DHCP Option 60 vendor class (e.g. 'MSFT 5.0', 'android-dhcp-14')")
	prlStr := fs.String("dhcp-prl", "", "Comma-separated DHCP Option 55 Parameter Request List")
	tcpWin := fs.Int("tcp-win", 0, "TCP SYN window size")
	downMode := fs.String("down-mode", "", "Override downstream mode")
	upMode := fs.String("up-mode", "", "Override upstream mode")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.Default()
	if *cfgPath != "" {
		var err error
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	}
	if *downMode != "" {
		cfg.TTL.Downstream.Mode = config.TTLMode(*downMode)
	}
	if *upMode != "" {
		cfg.TTL.Upstream.Mode = config.TTLMode(*upMode)
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		return err
	}

	var prl []int
	if *prlStr != "" {
		var err error
		prl, err = parseIntCSV(*prlStr)
		if err != nil {
			return err
		}
	}

	sig := fingerprint.Signals{
		MAC:         *mac,
		IP:          *ip,
		Hostname:    *hostname,
		ObservedTTL: *obsTTL,
		ObservedHL:  *obsHL,
		DHCPVendor:  *vendor,
		DHCPPRL:     prl,
		TCPWindow:   *tcpWin,
	}

	downAct, cls := fingerprint.ResolveAction(sig, "downstream", cfg.TTL.Downstream, cfg.TTL)
	upAct, _ := fingerprint.ResolveAction(sig, "upstream", cfg.TTL.Upstream, cfg.TTL)

	fmt.Printf("Classification: OS=%s  BaseTTL=%d  Confidence=%s  Source=%s\n",
		cls.OS, cls.BaseTTL, cls.Confidence, cls.Source)
	fmt.Printf("Downstream:     op=%s  value=%d  (%s)\n", downAct.Op, downAct.Value, downAct.Reason)
	fmt.Printf("Upstream:       op=%s  value=%d  (%s)\n", upAct.Op, upAct.Value, upAct.Reason)
	return nil
}

func cmdControlReload(args []string) error {
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "/run/upspot", "Directory containing Upspot runtime state")
	cfgPath := fs.String("config", "", "Optional config JSON file to push to running daemon")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cl := control.NewClient(*stateDir)
	if !cl.Available() {
		return errors.New("upspot daemon control socket not found (is upspot running?)")
	}
	var cfgPtr *config.Config
	if *cfgPath != "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		cfgPtr = &cfg
	}
	resp, err := cl.Reload(cfgPtr)
	if err != nil {
		return err
	}
	fmt.Println(resp.Message)
	return nil
}

func cmdControlMAC(action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	stateDir := fs.String("state-dir", "/run/upspot", "Directory containing Upspot runtime state")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: upspot %s [-state-dir /run/upspot] <mac>", action)
	}
	mac := fs.Arg(0)
	cl := control.NewClient(*stateDir)
	if !cl.Available() {
		return errors.New("upspot daemon control socket not found (is upspot running?)")
	}
	switch action {
	case "kick":
		if err := cl.Kick(mac); err != nil {
			return err
		}
		fmt.Printf("Kicked %s\n", mac)
	case "block":
		if err := cl.Block(mac); err != nil {
			return err
		}
		fmt.Printf("Blocked %s\n", mac)
	case "unblock":
		if err := cl.Unblock(mac); err != nil {
			return err
		}
		fmt.Printf("Unblocked %s\n", mac)
	case "pause":
		if err := cl.SetPaused(mac, true); err != nil {
			return err
		}
		fmt.Printf("Paused %s\n", mac)
	case "unpause":
		if err := cl.SetPaused(mac, false); err != nil {
			return err
		}
		fmt.Printf("Resumed %s\n", mac)
	}
	return nil
}

func parseIntCSV(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid integer %q", part)
		}
		out = append(out, v)
	}
	return out, nil
}
