package execx

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Result captures the stdout and stderr of an executed command.
type Result struct {
	Stdout string
	Stderr string
}

// Runner abstracts external command execution so firewall and hotspot
// managers can be unit-tested deterministically without touching host state.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (Result, error)
	LookPath(file string) (string, error)
}

// OSRunner executes commands against the local operating system.
type OSRunner struct{}

// Run executes a command with context cancellation and captures its output.
func (OSRunner) Run(ctx context.Context, name string, args ...string) (Result, error) {
	resolved := name
	if p, err := resolveBinary(name); err == nil {
		resolved = p
	}
	cmd := exec.CommandContext(ctx, resolved, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := Result{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		msg := strings.TrimSpace(res.Stderr)
		if msg == "" {
			msg = strings.TrimSpace(res.Stdout)
		}
		if msg != "" {
			return res, fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, msg)
		}
		return res, fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return res, nil
}

// LookPath checks whether an executable exists on PATH or standard system sbin directories.
func (OSRunner) LookPath(file string) (string, error) {
	return resolveBinary(file)
}

func resolveBinary(file string) (string, error) {
	if p, err := exec.LookPath(file); err == nil {
		return p, nil
	}
	if !strings.Contains(file, "/") {
		for _, dir := range []string{"/usr/local/sbin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/bin", "/bin"} {
			candidate := filepath.Join(dir, file)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() && (info.Mode()&0o111 != 0) {
				return candidate, nil
			}
		}
	}
	return "", fmt.Errorf("executable file %q not found", file)
}
