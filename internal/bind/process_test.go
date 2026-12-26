package bind

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStatusUsesConfiguredArguments(t *testing.T) {
	cfg := testConfig(t)
	toolsDir := makeDir(t, filepath.Dir(cfg.WorkDir), "tool dir")
	cfg.Tools.RNDC = script(t, toolsDir, "rndc test", `
printf '%s\n' "$(pwd)" "$@"
printf '%s\n' "${BIND_ADMIN_POSTGRES_DSN-unset}"
`)
	cfg.RNDC = RNDCConfig{
		ConfigFile: filepath.Join(cfg.WorkDir, "rndc config; name.conf"),
		KeyFile:    filepath.Join(cfg.WorkDir, "rndc key"),
		Server:     "::1",
		Port:       19530,
	}
	writeFile(t, cfg.RNDC.ConfigFile, "")
	writeFile(t, cfg.RNDC.KeyFile, "")
	t.Setenv("BIND_ADMIN_POSTGRES_DSN", "example-credential")

	out, err := openInstance(t, cfg).Status(t.Context())
	want := []string{
		cfg.WorkDir,
		"-c", cfg.RNDC.ConfigFile,
		"-k", cfg.RNDC.KeyFile,
		"-s", "::1",
		"-p", "19530",
		"status", "unset",
	}
	if err != nil || !reflect.DeepEqual(strings.Split(strings.TrimSpace(out), "\n"), want) {
		t.Fatalf("rndc invocation = %q, %v, want %q", out, err, want)
	}
}

func TestStatusRejectsMissingExplicitCredentials(t *testing.T) {
	cfg := testConfig(t)
	cfg.Tools.RNDC = script(t, cfg.WorkDir, "rndc", "printf 'unexpected call'")
	cfg.RNDC.ConfigFile = filepath.Join(cfg.WorkDir, "missing.conf")
	out, err := openInstance(t, cfg).Status(t.Context())
	if !errors.Is(err, os.ErrNotExist) || out != "" {
		t.Fatalf("status = %q, %v, want missing config error", out, err)
	}
}

func TestCommandDeadline(t *testing.T) {
	for _, tc := range []struct {
		name      string
		timeout   time.Duration
		caller    time.Duration
		wantError error
	}{
		{"command", 60 * time.Millisecond, 5 * time.Second, context.DeadlineExceeded},
		{"caller", 5 * time.Second, 60 * time.Millisecond, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), tc.caller)
			defer cancel()
			runner := commandRunner{timeout: tc.timeout, outputLimit: 256}
			start := time.Now()
			if _, err := runner.run(ctx, "/", "/bin/sleep", "5"); !errors.Is(err, tc.wantError) {
				t.Fatalf("command error = %v, want %v", err, tc.wantError)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("command returned too late")
			}
		})
	}
}

func TestCommandOutputLimit(t *testing.T) {
	runner := commandRunner{timeout: time.Second, outputLimit: 8}
	got, err := runner.run(t.Context(), "/", "/bin/sh", "-c", "printf abcd; printf efgh >&2")
	if err != nil || got.stdout != "abcd" || got.stderr != "efgh" {
		t.Fatalf("output at limit = %+v, %v", got, err)
	}
	for _, cmd := range []string{
		"printf abcdefghi",
		"printf abcdefghi >&2",
		"printf abcd; printf efghi >&2",
		"printf abcdefghi >&2; exit 1",
	} {
		got, err := runner.run(t.Context(), "/", "/bin/sh", "-c", cmd)
		if !errors.Is(err, ErrOutputLimit) || got != (commandResult{}) {
			t.Fatalf("output above limit = %+v, %v", got, err)
		}
	}
}

func TestProbeReportsIndependentPrerequisites(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, "")
	if err := os.Chmod(cfg.StateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Tools.Named = script(t, cfg.WorkDir, "named", "printf 'BIND 9.20.32 (Stable Release)\n'")
	cfg.Tools.CheckConf = script(t, cfg.WorkDir, "named-checkconf", "printf '9.20.32\n'")
	cfg.Tools.CheckZone = filepath.Join(cfg.WorkDir, "missing-checkzone")
	cfg.Tools.RNDC = script(t, cfg.WorkDir, "rndc", `
case "$1" in
	-h) printf 'Usage: rndc ...\n' >&2 ;;
	status) printf 'credential example\n' >&2; exit 1 ;;
esac
`)
	report := openInstance(t, cfg).Probe(t.Context())
	want := Capabilities{
		ReadConfiguration:  true,
		CheckConfiguration: true,
		WriteManagedZones:  true,
	}
	if report.Capabilities != want {
		t.Fatalf("probe capabilities = %+v, want %+v (%+v)", report.Capabilities, want, report)
	}
	if !report.Tools.RNDC.Available || report.Control.Problem != "command failed" {
		t.Fatalf("rndc checks = %+v, %+v", report.Tools.RNDC, report.Control)
	}
	if report.Tools.Named.Version != "9.20.32" || report.Tools.CheckZone.Problem != "path does not exist" {
		t.Fatalf("tool probes = %+v", report.Tools)
	}
	if report.StateDir.Problem != errStateMode.Error() {
		t.Fatalf("state directory probe = %+v", report.StateDir)
	}
}
