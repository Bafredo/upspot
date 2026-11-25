package notify

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// Notifier sends throttled desktop notifications to the active desktop user session.
type Notifier struct {
	mu      sync.Mutex
	enabled bool
	uid     int
	seen    map[string]time.Time
}

// New creates a Notifier targeting targetUID (e.g. from PKEXEC_UID/SUDO_UID, or current UID).
func New(enabled bool, targetUID int) *Notifier {
	if targetUID < 0 {
		targetUID = os.Getuid()
	}
	return &Notifier{
		enabled: enabled,
		uid:     targetUID,
		seen:    make(map[string]time.Time),
	}
}

// Send dispatches a desktop notification best-effort, deduplicated per key within cooldown.
func (n *Notifier) Send(key, title, body string, cooldown time.Duration) {
	if !n.enabled || n.uid < 0 {
		return
	}
	n.mu.Lock()
	if last, ok := n.seen[key]; ok && time.Since(last) < cooldown {
		n.mu.Unlock()
		return
	}
	n.seen[key] = time.Now()
	n.mu.Unlock()

	bin, err := exec.LookPath("notify-send")
	if err != nil {
		return
	}

	busPath := fmt.Sprintf("/run/user/%d/bus", n.uid)
	if _, err := os.Stat(busPath); err != nil {
		return
	}

	go func() {
		var cmd *exec.Cmd
		env := []string{
			"DBUS_SESSION_BUS_ADDRESS=unix:path=" + busPath,
			fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", n.uid),
			"DISPLAY=:0",
		}
		if os.Geteuid() == 0 && n.uid != 0 {
			// Run notify-send under the desktop user's UID so DBus session accepts it.
			cmd = exec.Command("runuser", "-u", "#"+strconv.Itoa(n.uid), "--", bin, "-a", "Upspot", "-i", "network-wireless-hotspot", title, body)
		} else {
			cmd = exec.Command(bin, "-a", "Upspot", "-i", "network-wireless-hotspot", title, body)
		}
		cmd.Env = append(os.Environ(), env...)
		_ = cmd.Run()
	}()
}
