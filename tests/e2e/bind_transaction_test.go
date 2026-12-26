//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestProductionBinaryDetectsInterruptedFileTransaction(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	unit, transactionID := "named@recovery.service", "tx-TEST-RECOVERY"
	pending := filepath.Join(state, "bind-transactions-"+unit, "pending")
	if err := os.MkdirAll(pending, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(pending, "manifest.json")
	record := fmt.Sprintf(`{"version":1,"id":%q,"files":[{"path":"/etc/bind/named.conf","before":{"name":"before-2"}}]}`, transactionID)
	if err := os.WriteFile(manifest, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}

	log, err := os.CreateTemp(t.TempDir(), "server-stderr-")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	bin := filepath.Join(moduleRoot(t), "bin", "server")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(),
		"ADDR=127.0.0.1:0",
		"BASE_URL=http://127.0.0.1",
		"BIND_ADMIN_TRUSTED_PROXY=",
		"BIND_ADMIN_AUTH_BACKEND=sqlite",
		"BIND_ADMIN_STATE_DIR="+state,
		"BIND_UNIT="+unit,
	)
	cmd.Stderr = log
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()
	waitForListen(t, stdout, io.NewSectionReader(log, 0, 64<<10))

	output, err := os.ReadFile(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(output, []byte(`"msg":"BIND file transaction needs recovery"`)) ||
		!bytes.Contains(output, []byte(`"unit":"`+unit+`"`)) ||
		!bytes.Contains(output, []byte(`"transaction":"`+transactionID+`"`)) {
		t.Fatalf("server did not report the interrupted transaction: %s", output)
	}
	if data, err := os.ReadFile(manifest); err != nil || string(data) != record {
		t.Fatalf("server changed the pending recovery record: %q, %v", data, err)
	}
}
