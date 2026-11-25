package main

import (
	"path/filepath"
	"testing"

	"upspot/internal/config"
	"upspot/internal/fingerprint"
)

func TestAppConfigAndClassifyPreview(t *testing.T) {
	app := &App{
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
}
