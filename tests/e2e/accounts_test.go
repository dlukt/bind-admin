//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootstrapAdmin(t *testing.T) {
	bin := filepath.Join(moduleRoot(t), "bin", "server")
	stateDir := t.TempDir()
	const password = "e2e-administrator-password"
	bootstrap := func() (string, error) {
		cmd := exec.CommandContext(t.Context(), bin, "bootstrap-admin", "--email", "admin@example.com", "--username", "admin")
		cmd.Env = append(os.Environ(), "BIND_ADMIN_AUTH_BACKEND=sqlite", "BIND_ADMIN_STATE_DIR="+stateDir)
		cmd.Stdin = strings.NewReader(password + "\n")
		out, err := cmd.CombinedOutput()
		if strings.Contains(string(out), password) {
			t.Fatal("bootstrap output disclosed the administrator password")
		}
		return string(out), err
	}
	if out, err := bootstrap(); err != nil || out != "Administrator created.\n" {
		t.Fatalf("bootstrap output = %q, error = %v", out, err)
	}
	if out, err := bootstrap(); err == nil || !strings.Contains(out, "an administrator already exists") {
		t.Fatalf("repeated bootstrap output = %q, error = %v", out, err)
	}
}
