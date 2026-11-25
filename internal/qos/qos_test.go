package qos

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/execx"
)

type mockTCRunner struct {
	calls []string
}

func (m *mockTCRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	m.calls = append(m.calls, name+" "+strings.Join(args, " "))
	return execx.Result{}, nil
}

func (m *mockTCRunner) LookPath(file string) (string, error) {
	if file == "tc" {
		return "/usr/sbin/tc", nil
	}
	return "", fmt.Errorf("missing: %s", file)
}

func TestShaperSyncAndCleanup(t *testing.T) {
	mr := &mockTCRunner{}
	sh := NewShaper(mr, "ap0")

	hs := config.Default().Hotspot
	hs.RateLimitDownKbps = 5000
	ttl := config.Default().TTL
	ttl.ClientRates = []config.ClientRateLimit{
		{MatchMAC: "aa:bb:cc:dd:ee:01", DownKbps: 2000, UpKbps: 1000},
	}
	cl := []clients.Client{
		{MAC: "aa:bb:cc:dd:ee:01", IPv4: "10.42.0.50"},
	}

	if err := sh.Sync(context.Background(), hs, ttl, cl); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	joined := strings.Join(mr.calls, "\n")
	for _, want := range []string{
		"tc qdisc replace dev ap0 root handle 1: htb default 999",
		"tc class replace dev ap0 parent 1: classid 1:10 htb rate 2000kbit ceil 2000kbit",
		"match ip dst 10.42.0.50/32 flowid 1:10",
		"match ip src 10.42.0.50/32 police rate 1000kbit",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}

	before := len(mr.calls)
	if err := sh.Sync(context.Background(), hs, ttl, cl); err != nil || len(mr.calls) != before {
		t.Fatalf("expected idempotent Sync, err=%v", err)
	}

	sh.Cleanup(context.Background())
	if !strings.Contains(strings.Join(mr.calls, "\n"), "tc qdisc del dev ap0 root") {
		t.Fatal("expected tc cleanup call")
	}
}
