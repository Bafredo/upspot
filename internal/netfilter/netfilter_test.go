package netfilter

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/execx"
	"upspot/internal/fingerprint"
)

type recordedCall struct {
	bin  string
	args []string
}

type mockRunner struct {
	calls []recordedCall
	bins  map[string]bool
	failC bool
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) (execx.Result, error) {
	m.calls = append(m.calls, recordedCall{bin: name, args: append([]string(nil), args...)})
	if m.failC && len(args) >= 3 && args[2] == "-C" {
		return execx.Result{}, fmt.Errorf("missing rule")
	}
	return execx.Result{}, nil
}

func (m *mockRunner) LookPath(file string) (string, error) {
	if m.bins[file] {
		return "/usr/sbin/" + file, nil
	}
	return "", fmt.Errorf("not found: %s", file)
}

func TestSyncIPTablesEmitsPerClientAndFallbackRules(t *testing.T) {
	mr := &mockRunner{
		bins:  map[string]bool{"iptables": true, "ip6tables": true},
		failC: true,
	}
	cfg := config.Default().TTL
	cfg.IPv6 = false
	cfg.Downstream.Mode = config.ModeIncrement
	cfg.Downstream.IncrementValue = 1
	cfg.Upstream.Mode = config.ModeOSMatch

	eng, err := NewEngine(mr, cfg, "ap0")
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	if err := eng.Init(context.Background()); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	cl := []clients.Client{
		{
			MAC:        "aa:bb:cc:dd:ee:01",
			IPv4:       "10.42.0.50",
			Downstream: fingerprint.TTLAction{Op: fingerprint.OpInc, Value: 1},
			Upstream:   fingerprint.TTLAction{Op: fingerprint.OpSet, Value: 128},
		},
	}

	plan := BuildPlan(eng.Driver(), "ap0", "10.42.0.0/24", cfg, cl)
	changed, err := eng.Sync(context.Background(), plan)
	if err != nil || !changed {
		t.Fatalf("Sync failed: changed=%v err=%v", changed, err)
	}

	// Second Sync with same plan must be a no-op.
	before := len(mr.calls)
	changed, err = eng.Sync(context.Background(), plan)
	if err != nil || changed || len(mr.calls) != before {
		t.Fatalf("expected idempotent Sync no-op, changed=%v err=%v", changed, err)
	}

	var joined []string
	for _, c := range mr.calls {
		joined = append(joined, c.bin+" "+strings.Join(c.args, " "))
	}
	all := strings.Join(joined, "\n")

	for _, want := range []string{
		"iptables -t mangle -A UPSPOT_PRE -i ap0 -m ttl --ttl-eq 1 -j TTL --ttl-inc 1",
		"iptables -t mangle -A UPSPOT_PRE ! -i ap0 -m ttl --ttl-eq 1 -j TTL --ttl-inc 1",
		"iptables -t mangle -A UPSPOT_FWD -i ap0 -s 10.42.0.50 -j TTL --ttl-set 128",
		"iptables -t mangle -A UPSPOT_FWD -i ap0 -s 10.42.0.50 -j RETURN",
		"iptables -t mangle -A UPSPOT_POST -o ap0 -d 10.42.0.50 -j TTL --ttl-inc 1",
		"iptables -t mangle -A UPSPOT_POST -o ap0 -d 10.42.0.50 -j RETURN",
		"iptables -t mangle -A UPSPOT_POST -o ap0 -j TTL --ttl-inc 1",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("expected command %q in:\n%s", want, all)
		}
	}
}

func TestParseIPTablesCounters(t *testing.T) {
	sample := `Chain UPSPOT_POST (1 references)
 pkts bytes target     prot opt in     out     source               destination
  120 18400 TTL        all  --  *      ap0     0.0.0.0/0            10.42.0.50           TTL set to 128
  120 18400 RETURN     all  --  *      ap0     0.0.0.0/0            10.42.0.50
   45  6120 TTL        all  --  *      ap0     0.0.0.0/0            0.0.0.0/0            TTL increment by 1`
	got := ParseIPTablesCounters(sample, "dst")
	if len(got) != 1 || got["10.42.0.50"][0] != 120 || got["10.42.0.50"][1] != 18400 {
		t.Fatalf("unexpected counters: %+v", got)
	}
}
