package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"upspot/internal/config"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
)

type mockGUIRunner struct{}

func (mockGUIRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	if name == "ip" && len(args) >= 3 && args[1] == "link" {
		return execx.Result{Stdout: `[
			{"ifname":"lo","operstate":"UNKNOWN","address":"00:00:00:00:00:00"},
			{"ifname":"wlp0s20f3","operstate":"UP","address":"0c:7a:15:95:1e:b0"},
			{"ifname":"enp0s31f6","operstate":"DOWN","address":"10:20:30:40:50:60"},
			{"ifname":"docker0","operstate":"DOWN","address":"02:42:ac:11:00:01"}
		]`}, nil
	}
	return execx.Result{}, nil
}

func (mockGUIRunner) LookPath(file string) (string, error) {
	return "", fmt.Errorf("missing: %s", file)
}

func TestAppConfigOverridesAndClassifyPreview(t *testing.T) {
	app := &App{
		runner:     mockGUIRunner{},
		configPath: filepath.Join(t.TempDir(), "upspot.json"),
	}
	cfg := config.Default()
	cfg.Hotspot.SSID = "GUISpot"
	if _, err := app.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	res, err := app.ClassifyPreview(118, "", "", "os-match", "increment")
	if err != nil {
		t.Fatalf("ClassifyPreview failed: %v", err)
	}
	if res.Classification.OS != "windows" || res.Downstream.Op != fingerprint.OpSet || res.Downstream.Value != 128 {
		t.Fatalf("unexpected ClassifyPreview result: %+v", res)
	}
	if res.Upstream.Op != fingerprint.OpInc || res.Upstream.Value != 1 {
		t.Fatalf("unexpected upstream action: %+v", res.Upstream)
	}

	updated, err := app.AddClientOverride("AA:BB:CC:11:22:33", "10.42.0.55", "", "linux", 65, 65)
	if err != nil {
		t.Fatalf("AddClientOverride failed: %v", err)
	}
	if len(updated.TTL.ClientOverrides) != 1 || updated.TTL.ClientOverrides[0].DownstreamTTL != 65 {
		t.Fatalf("unexpected overrides: %+v", updated.TTL.ClientOverrides)
	}

	afterDel, err := app.DeleteClientOverride(0)
	if err != nil {
		t.Fatalf("DeleteClientOverride failed: %v", err)
	}
	if len(afterDel.TTL.ClientOverrides) != 0 {
		t.Fatalf("expected 0 overrides after delete, got %d", len(afterDel.TTL.ClientOverrides))
	}

	osMapCfg, err := app.UpdateOSTTLMap(map[string]int{"windows": 129, "linux": 65})
	if err != nil {
		t.Fatalf("UpdateOSTTLMap failed: %v", err)
	}
	if osMapCfg.TTL.OSTTLMap["windows"] != 129 {
		t.Fatalf("expected custom windows TTL 129, got %+v", osMapCfg.TTL.OSTTLMap)
	}

	ifaces := app.listInterfaces(context.Background(), []string{"wlp0s20f3"}, "wlp0s20f3")
	if len(ifaces) != 2 || ifaces[0].Name != "wlp0s20f3" || !ifaces[0].IsDefault || ifaces[0].Kind != "wifi" {
		t.Fatalf("unexpected interface list: %+v", ifaces)
	}

	if !isPIDAlive(os.Getpid()) {
		t.Fatal("expected current process PID to be alive")
	}
	if !isPIDAlive(1) {
		t.Fatal("expected PID 1 (init/root, EPERM) to be detected as alive")
	}

	if _, err := app.BlockClient("aa:bb:cc:dd:ee:99"); err != nil {
		t.Fatalf("BlockClient failed: %v", err)
	}
	if _, err := app.PinStaticIP("aa:bb:cc:dd:ee:99", "10.42.0.99", "pinned"); err != nil {
		t.Fatalf("PinStaticIP failed: %v", err)
	}
	if _, err := app.SetClientRateLimit("aa:bb:cc:dd:ee:99", "10.42.0.99", 2500, 1000); err != nil {
		t.Fatalf("SetClientRateLimit failed: %v", err)
	}
}
