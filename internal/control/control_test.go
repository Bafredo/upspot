package control

import (
	"context"
	"os"
	"testing"
	"time"

	"upspot/internal/config"
)

type stubHandler struct {
	kicked   string
	blocked  string
	paused   string
	reloaded bool
}

func (s *stubHandler) ReloadConfig(_ *config.Config) (ReloadResponse, error) {
	s.reloaded = true
	return ReloadResponse{OK: true, Message: "reloaded"}, nil
}
func (s *stubHandler) KickMAC(mac string) error             { s.kicked = mac; return nil }
func (s *stubHandler) BlockMAC(mac string) error            { s.blocked = mac; return nil }
func (s *stubHandler) UnblockMAC(mac string) error          { return nil }
func (s *stubHandler) SetPaused(mac string, p bool) error   { s.paused = mac; return nil }
func (s *stubHandler) SnapshotJSON() ([]byte, error)        { return []byte(`{"ok":true}`), nil }

func TestControlServerAndClientPeerAuth(t *testing.T) {
	dir := t.TempDir()
	h := &stubHandler{}
	srv := NewServer(dir, os.Getuid(), h)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() { _ = srv.StartWithPeerAuth(ctx) }()

	cl := NewClient(dir)
	for range 30 {
		if cl.Available() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !cl.Available() {
		t.Fatal("control socket never became available")
	}

	cfg := config.Default()
	resp, err := cl.Reload(&cfg)
	if err != nil || !resp.OK || !h.reloaded {
		t.Fatalf("Reload failed: resp=%+v err=%v", resp, err)
	}
	if err := cl.Kick("aa:bb:cc:dd:ee:01"); err != nil || h.kicked != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("Kick failed: err=%v kicked=%s", err, h.kicked)
	}
	if err := cl.Block("aa:bb:cc:dd:ee:02"); err != nil || h.blocked != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("Block failed: err=%v blocked=%s", err, h.blocked)
	}
	if err := cl.SetPaused("aa:bb:cc:dd:ee:03", true); err != nil || h.paused != "aa:bb:cc:dd:ee:03" {
		t.Fatalf("SetPaused failed: err=%v paused=%s", err, h.paused)
	}
}
