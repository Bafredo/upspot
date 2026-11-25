package fingerprint

import (
	"testing"

	"upspot/internal/config"
)

func TestSnapToWellAccepted(t *testing.T) {
	well := []int{64, 128, 255}
	cases := []struct {
		obs      int
		strategy config.SnapStrategy
		want     int
	}{
		{64, config.SnapNearest, 64},
		{63, config.SnapNearest, 64},
		{65, config.SnapNearest, 64},
		{100, config.SnapNearest, 128},
		{127, config.SnapNearest, 128},
		{200, config.SnapNearest, 255},
		{65, config.SnapCeil, 128},
		{127, config.SnapFloor, 64},
		{96, config.SnapNearest, 128}, // equidistant: 32 from 64 and 128 -> breaks tie upward to 128
	}
	for _, tc := range cases {
		got, _ := SnapToWellAccepted(tc.obs, well, tc.strategy)
		if got != tc.want {
			t.Errorf("SnapToWellAccepted(%d, %s) = %d, want %d", tc.obs, tc.strategy, got, tc.want)
		}
	}
}

func TestClassifySignalsAndOverrides(t *testing.T) {
	cfg := config.Default().TTL
	cfg.ClientOverrides = []config.ClientOverride{
		{MatchMAC: "11:22:33:44:55:66", OS: "windows", DownstreamTTL: 129},
	}

	// Override wins even if observed TTL is 64
	cls := Classify(Signals{MAC: "11:22:33:44:55:66", ObservedTTL: 64}, cfg)
	if cls.OS != "windows" || cls.BaseTTL != 128 || cls.Confidence != "manual" {
		t.Fatalf("unexpected override classification: %+v", cls)
	}
	act, _ := ResolveAction(Signals{MAC: "11:22:33:44:55:66", ObservedTTL: 64}, "downstream", config.DirectionConfig{
		Enabled: true,
		Mode:    config.ModeOSMatch,
	}, cfg)
	if act.Op != OpSet || act.Value != 129 {
		t.Fatalf("expected override downstream_ttl=129, got %+v", act)
	}

	// DHCP Windows vendor
	cls = Classify(Signals{DHCPVendor: "MSFT 5.0"}, cfg)
	if cls.OS != "windows" || cls.BaseTTL != 128 {
		t.Fatalf("expected windows from DHCP vendor, got %+v", cls)
	}

	// DHCP Android vendor
	cls = Classify(Signals{DHCPVendor: "android-dhcp-14"}, cfg)
	if cls.OS != "android" || cls.BaseTTL != 64 {
		t.Fatalf("expected android from DHCP vendor, got %+v", cls)
	}

	// Non-standard TTL snaps to closest well-accepted value
	cls = Classify(Signals{ObservedTTL: 118}, cfg)
	if cls.BaseTTL != 128 || cls.OS != "windows" {
		t.Fatalf("expected 118 to snap to 128 (windows), got %+v", cls)
	}
}

func TestResolveActionIncrementAndOffset(t *testing.T) {
	cfg := config.Default().TTL
	incDir := config.DirectionConfig{
		Enabled:        true,
		Mode:           config.ModeIncrement,
		IncrementValue: 2,
	}
	act, _ := ResolveAction(Signals{ObservedTTL: 128}, "downstream", incDir, cfg)
	if act.Op != OpInc || act.Value != 2 {
		t.Fatalf("expected inc 2, got %+v", act)
	}

	osDir := config.DirectionConfig{
		Enabled:   true,
		Mode:      config.ModeOSMatch,
		TTLOffset: 1,
	}
	act, _ = ResolveAction(Signals{ObservedTTL: 64}, "upstream", osDir, cfg)
	if act.Op != OpSet || act.Value != 65 {
		t.Fatalf("expected set 65 (64 + 1 offset), got %+v", act)
	}
}
