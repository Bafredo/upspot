package clients

import (
	"testing"
	"time"

	"upspot/internal/config"
	"upspot/internal/fingerprint"
	"upspot/internal/packet"
)

func TestTrackerIngestsLeaseAndPacketSignals(t *testing.T) {
	cfg := config.Default().TTL
	cfg.Downstream.Mode = config.ModeOSMatch
	cfg.Upstream.Mode = config.ModeIncrement
	cfg.Upstream.IncrementValue = 1

	tr := NewTracker(cfg, "10.42.0.1")
	tr.IngestLease("AA:BB:CC:DD:EE:01", "10.42.0.50", "win-laptop", time.Now())
	tr.IngestObservation(packet.Observation{
		SrcMAC:     "aa:bb:cc:dd:ee:01",
		SrcIP:      "10.42.0.50",
		TTL:        128,
		IsDHCP:     true,
		DHCPVendor: "MSFT 5.0",
		Timestamp:  time.Now(),
	})

	snap := tr.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("expected 1 client, got %d", len(snap))
	}
	c := snap[0]
	if c.Classification.OS != "windows" {
		t.Fatalf("expected windows OS, got %q", c.Classification.OS)
	}
	if c.Downstream.Op != fingerprint.OpSet || c.Downstream.Value != 128 {
		t.Fatalf("expected downstream set 128, got %+v", c.Downstream)
	}
	if c.Upstream.Op != fingerprint.OpInc || c.Upstream.Value != 1 {
		t.Fatalf("expected upstream inc 1, got %+v", c.Upstream)
	}
}

func TestParseDnsmasqAndNeighbors(t *testing.T) {
	leases := ParseDnsmasqLeases("1732550000 aa:bb:cc:11:22:33 10.42.0.15 Pixel-8 *\n")
	if len(leases) != 1 || leases[0].Hostname != "Pixel-8" || leases[0].IP != "10.42.0.15" {
		t.Fatalf("unexpected leases: %+v", leases)
	}

	neigh := ParseIPNeighJSON(`[{"dst":"10.42.0.15","lladdr":"AA:BB:CC:11:22:33","state":["REACHABLE"]},{"dst":"10.42.0.99","state":["FAILED"]}]`)
	if len(neigh) != 1 || neigh[0].MAC != "aa:bb:cc:11:22:33" {
		t.Fatalf("unexpected neigh: %+v", neigh)
	}

	macs := ParseIWStationDump("Station aa:bb:cc:11:22:33 (on ap0)\n\tinactive time:\t100 ms\n")
	if len(macs) != 1 || macs[0] != "aa:bb:cc:11:22:33" {
		t.Fatalf("unexpected iw station macs: %v", macs)
	}
}
