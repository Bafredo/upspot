package daemon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"upspot/internal/clients"
	"upspot/internal/config"
	"upspot/internal/hotspot"
)

// State represents the live runtime snapshot persisted to <state_dir>/state.json.
type State struct {
	PID             int                    `json:"pid"`
	StartedAt       time.Time              `json:"started_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	Driver          config.NetfilterDriver `json:"driver"`
	Hotspot         hotspot.RuntimeInfo    `json:"hotspot"`
	Downstream      config.DirectionConfig `json:"downstream"`
	Upstream        config.DirectionConfig `json:"upstream"`
	PreserveTTL1    bool                   `json:"preserve_ttl1"`
	MaxClients      int                    `json:"max_clients"`
	MACFilterMode   config.MACFilterMode   `json:"mac_filter_mode"`
	ClientIsolation bool                   `json:"client_isolation"`
	PausedMACs      []string               `json:"paused_macs,omitempty"`
	Clients         []clients.Client       `json:"clients"`
}

// StateFilePath returns the state JSON path inside stateDir.
func StateFilePath(stateDir string) string {
	if stateDir == "" {
		stateDir = "/run/upspot"
	}
	return filepath.Join(stateDir, "state.json")
}

// WriteState atomically persists runtime state to disk.
func WriteState(stateDir string, st State) error {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("mkdir state dir: %w", err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	path := StateFilePath(stateDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadState reads the persisted daemon state.
func ReadState(stateDir string) (State, error) {
	var st State
	data, err := os.ReadFile(StateFilePath(stateDir))
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(data, &st)
	return st, err
}

// RemoveState deletes the state file on clean shutdown.
func RemoveState(stateDir string) {
	_ = os.Remove(StateFilePath(stateDir))
}
