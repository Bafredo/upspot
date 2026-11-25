package hotspot

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"upspot/internal/config"
	"upspot/internal/execx"
)

type mockHotspotRunner struct {
	bins        map[string]bool
	calls       []string
	upstreamDev string
	iwListOut   string
	iwInfoOut   string
}

func (m *mockHotspotRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	m.calls = append(m.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "ip" && len(args) >= 4 && args[1] == "route":
		up := m.upstreamDev
		if up == "" {
			up = "enp0s31f6"
		}
		return execx.Result{Stdout: fmt.Sprintf(`[{"dst":"default","dev":%q}]`, up)}, nil
	case name == "iw" && len(args) == 1 && args[0] == "dev":
		return execx.Result{Stdout: "phy#0\n\tInterface wlp0s20f3\n\t\ttype managed\n"}, nil
	case name == "iw" && len(args) == 1 && args[0] == "list":
		return execx.Result{Stdout: m.iwListOut}, nil
	case name == "iw" && len(args) == 3 && args[2] == "info":
		return execx.Result{Stdout: m.iwInfoOut}, nil
	case name == "ip" && len(args) >= 4 && args[2] == "addr":
		return execx.Result{Stdout: `[{"addr_info":[{"local":"10.42.0.1","prefixlen":24}]}]`}, nil
	case name == "ip" && len(args) >= 4 && args[2] == "link":
		return execx.Result{Stdout: `[{"address":"0c:7a:15:95:1e:b0"}]`}, nil
	case name == "sysctl" && len(args) >= 2 && args[0] == "-n":
		return execx.Result{Stdout: "0\n"}, nil
	default:
		return execx.Result{}, nil
	}
}

func (m *mockHotspotRunner) LookPath(file string) (string, error) {
	if m.bins[file] {
		return "/usr/bin/" + file, nil
	}
	return "", fmt.Errorf("missing: %s", file)
}

func TestNMCLIStartAndStopWhenUpstreamIsEthernet(t *testing.T) {
	mr := &mockHotspotRunner{
		bins:        map[string]bool{"nmcli": true, "iw": true, "ip": true},
		upstreamDev: "enp0s31f6",
	}
	cfg := config.Default()
	cfg.Hotspot.SSID = "MyTestSpot"
	cfg.Hotspot.Password = "secretpass"

	mgr := NewManager(mr, cfg)
	info, err := mgr.Start(context.Background())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if info.Backend != config.BackendNMCLI || info.HotspotIface != "wlp0s20f3" || info.Upstream != "enp0s31f6" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if err := mgr.Stop(context.Background()); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}

	joined := strings.Join(mr.calls, "\n")
	if !strings.Contains(joined, "nmcli device wifi hotspot ifname wlp0s20f3 con-name upspot-hotspot ssid MyTestSpot") {
		t.Fatalf("expected nmcli hotspot start call, got:\n%s", joined)
	}
	if !strings.Contains(joined, "nmcli connection down upspot-hotspot") {
		t.Fatalf("expected nmcli teardown call, got:\n%s", joined)
	}
}

func TestAutoSelectsConcurrentVirtualAPWhenUpstreamIsWiFi(t *testing.T) {
	mr := &mockHotspotRunner{
		bins:        map[string]bool{"nmcli": true, "wpa_supplicant": true, "dnsmasq": true, "iw": true, "ip": true, "nft": true},
		upstreamDev: "wlp0s20f3",
		iwListOut:   "* #{ managed } <= 1, #{ AP, P2P-client, P2P-GO } <= 1",
		iwInfoOut:   "Interface wlp0s20f3\n\tchannel 1 (2412 MHz), width: 20 MHz\n",
	}
	cfg := config.Default()
	devs := []WiFiDevice{
		{Name: "ap0", Type: "managed"},
		{Name: "wlp0s20f3", Type: "managed", SSID: "HomeWiFi"},
	}
	backend, useVAP, baseIface, err := NewManager(mr, cfg).resolveBackendAndConcurrency(context.Background(), "wlp0s20f3", "wlp0s20f3", devs)
	if err != nil {
		t.Fatalf("resolveBackendAndConcurrency failed: %v", err)
	}
	if backend != config.BackendWPASupplicant || !useVAP || baseIface != "wlp0s20f3" {
		t.Fatalf("expected wpa_supplicant + virtualAP=true + base=wlp0s20f3, got backend=%s useVAP=%v base=%s", backend, useVAP, baseIface)
	}

	if mac := DeriveLocallyAdministeredMAC("0c:7a:15:95:1e:b0"); mac != "0e:7a:15:95:1e:b0" {
		t.Fatalf("unexpected derived MAC: %s", mac)
	}
}

func TestRenderConfigs(t *testing.T) {
	cfg := config.Default().Hotspot
	cfg.SSID = "CustomAP"
	cfg.Band = "a"
	cfg.Channel = 36
	cfg.MaxClients = 5
	cfg.ClientIsolation = true
	cfg.DNSServers = []string{"1.1.1.1"}
	cfg.MACFilterMode = config.MACFilterBlocklist
	cfg.MACBlocklist = []string{"aa:bb:cc:dd:ee:ff"}
	cfg.DHCPReservations = []config.DHCPReservation{{MAC: "11:22:33:44:55:66", IP: "10.42.0.50", Hostname: "nas"}}

	h := RenderHostapdConfig(cfg, "ap0")
	if !strings.Contains(h, "interface=ap0") || !strings.Contains(h, "max_num_sta=5") || !strings.Contains(h, "ap_isolate=1") {
		t.Fatalf("unexpected hostapd config:\n%s", h)
	}
	w := RenderWPASupplicantAPConfig(cfg, 5180)
	if !strings.Contains(w, "mode=2") || !strings.Contains(w, "ap_isolate=1") || !strings.Contains(w, "ap_scan=1") {
		t.Fatalf("unexpected wpa_supplicant config:\n%s", w)
	}
	d := RenderDnsmasqConfig(cfg, "ap0", "/run/upspot/dnsmasq.leases")
	for _, want := range []string{"interface=ap0", "listen-address=10.42.0.1", "dhcp-lease-max=5", "server=1.1.1.1", "dhcp-host=11:22:33:44:55:66,10.42.0.50,nas", "dhcp-host=aa:bb:cc:dd:ee:ff,ignore"} {
		if !strings.Contains(d, want) {
			t.Fatalf("expected %q in dnsmasq config:\n%s", want, d)
		}
	}
}
