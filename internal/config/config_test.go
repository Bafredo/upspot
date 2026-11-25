package config

import (
	"path/filepath"
	"testing"
)

func TestDefaultConfigIsValid(t *testing.T) {
	cfg := Default()
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() failed: %v", err)
	}
	if cfg.TTL.Downstream.Mode != ModeIncrement || cfg.TTL.Downstream.IncrementValue != 1 {
		t.Fatalf("unexpected downstream default: %+v", cfg.TTL.Downstream)
	}
	if cfg.TTL.Upstream.Mode != ModeOSMatch {
		t.Fatalf("unexpected upstream default: %+v", cfg.TTL.Upstream)
	}
}

func TestConfigValidationRejectsIncompatibleNFTIncrement(t *testing.T) {
	cfg := Default()
	cfg.TTL.Driver = DriverNFTables
	cfg.TTL.Downstream.Mode = ModeIncrement
	cfg.Normalize()
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when nft driver is combined with increment mode")
	}
}

func TestConfigSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "upspot.json")

	cfg := Default()
	cfg.Hotspot.SSID = "LabSpot"
	cfg.TTL.Downstream.Mode = ModeOSMatch
	cfg.TTL.Downstream.TTLOffset = 1
	cfg.TTL.ClientOverrides = []ClientOverride{
		{MatchMAC: "AA:BB:CC:DD:EE:FF", OS: "Windows"},
	}

	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Hotspot.SSID != "LabSpot" {
		t.Fatalf("got SSID %q, want LabSpot", loaded.Hotspot.SSID)
	}
	if loaded.TTL.ClientOverrides[0].MatchMAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("expected normalized lowercase MAC, got %q", loaded.TTL.ClientOverrides[0].MatchMAC)
	}
	if loaded.TTL.ClientOverrides[0].OS != "windows" {
		t.Fatalf("expected normalized lowercase OS, got %q", loaded.TTL.ClientOverrides[0].OS)
	}
}
