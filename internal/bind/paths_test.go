package bind

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	base := t.TempDir()
	cfg := DebianConfig()
	cfg.WorkDir = makeDir(t, base, "config")
	cfg.MainConfig = filepath.Join(cfg.WorkDir, "named.conf")
	cfg.ManagedZonesDir = makeDir(t, base, "managed")
	cfg.StateDir = makeDir(t, base, "state")
	cfg.ReadRoots = []string{cfg.WorkDir, cfg.ManagedZonesDir}
	cfg.WriteRoots = []string{cfg.ManagedZonesDir}
	return cfg
}

func makeDir(t *testing.T, base, name string) string {
	t.Helper()
	path := filepath.Join(base, name)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func openInstance(t *testing.T, cfg Config) *Instance {
	t.Helper()
	instance, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := instance.Close(); err != nil {
			t.Error(err)
		}
	})
	return instance
}

func TestReadPathGrants(t *testing.T) {
	cfg := testConfig(t)
	outside := makeDir(t, filepath.Dir(cfg.WorkDir), "config-extra")
	writeFile(t, filepath.Join(outside, "snippet.conf"), "outside")
	writeFile(t, filepath.Join(cfg.StateDir, "accounts.sqlite3"), "state")
	writeFile(t, filepath.Join(cfg.WorkDir, "snippet.conf"), "config root")
	writeFile(t, filepath.Join(cfg.ManagedZonesDir, "snippet.conf"), "managed root")
	makeDir(t, cfg.ManagedZonesDir, "nested")
	link(t, "snippet.conf", filepath.Join(cfg.WorkDir, "relative.conf"))
	link(t, filepath.Join(cfg.WorkDir, "snippet.conf"), filepath.Join(cfg.WorkDir, "absolute.conf"))
	link(t, filepath.Join(cfg.ManagedZonesDir, "nested"), filepath.Join(cfg.WorkDir, "other-root"))
	link(t, filepath.Join(outside, "snippet.conf"), filepath.Join(cfg.WorkDir, "outside.conf"))
	link(t, "../config-extra", filepath.Join(cfg.WorkDir, "outside-dir"))
	link(t, "b.conf", filepath.Join(cfg.WorkDir, "a.conf"))
	link(t, "a.conf", filepath.Join(cfg.WorkDir, "b.conf"))
	if err := unix.Mkfifo(filepath.Join(cfg.WorkDir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}

	instance := openInstance(t, cfg)
	for _, tc := range []struct{ name, want, path string }{
		{"./relative.conf", "config root", filepath.Join(cfg.WorkDir, "snippet.conf")},
		{"absolute.conf", "config root", filepath.Join(cfg.WorkDir, "snippet.conf")},
		{"other-root/../snippet.conf", "managed root", filepath.Join(cfg.ManagedZonesDir, "snippet.conf")},
		{"../managed/snippet.conf", "managed root", filepath.Join(cfg.ManagedZonesDir, "snippet.conf")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, resolved, err := instance.OpenRead(cfg.WorkDir, tc.name)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			data, err := io.ReadAll(f)
			if err != nil || string(data) != tc.want || resolved != tc.path {
				t.Fatalf("read = %q, %q, %v, want %q at %q", data, resolved, err, tc.want, tc.path)
			}
		})
	}
	for name, want := range map[string]error{
		"../config-extra/snippet.conf":                  ErrOutsideRoots,
		filepath.Join(outside, "snippet.conf"):          ErrOutsideRoots,
		"outside.conf":                                  ErrOutsideRoots,
		"outside-dir/../config/snippet.conf":            ErrOutsideRoots,
		filepath.Join(cfg.StateDir, "accounts.sqlite3"): ErrOutsideRoots,
		"a.conf":        errSymlinkLimit,
		"fifo":          errPathType,
		"snippet.conf/": errPathType,
	} {
		t.Run(name, func(t *testing.T) {
			if f, _, err := instance.OpenRead(cfg.WorkDir, name); !errors.Is(err, want) {
				if f != nil {
					f.Close()
				}
				t.Fatalf("read error = %v, want %v", err, want)
			}
		})
	}
}

func TestWritePathGrants(t *testing.T) {
	cfg := testConfig(t)
	zoneDir := makeDir(t, cfg.ManagedZonesDir, "zones")
	link(t, zoneDir, filepath.Join(cfg.ManagedZonesDir, "subdir"))
	link(t, cfg.WorkDir, filepath.Join(cfg.ManagedZonesDir, "config-link"))
	instance := openInstance(t, cfg)

	for _, name := range []string{cfg.WorkDir, "config-link", "../state"} {
		if dir, err := instance.OpenWriteDir(cfg.ManagedZonesDir, name); !errors.Is(err, ErrOutsideRoots) {
			if dir != nil {
				dir.Close()
			}
			t.Fatalf("write directory %q: %v, want %v", name, err, ErrOutsideRoots)
		}
	}
	dir, err := instance.OpenWriteDir(cfg.ManagedZonesDir, "subdir")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := dir.WriteFile("new.db", []byte("zone"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := dir.WriteFile("../escape.db", nil, 0o600); err == nil {
		t.Fatal("write escaped the scoped directory")
	}
	if content, err := os.ReadFile(filepath.Join(zoneDir, "new.db")); err != nil || string(content) != "zone" {
		t.Fatalf("new zone data = %q, %v", content, err)
	}
}

func TestGrantsPinDirectories(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, "approved")
	outside := makeDir(t, filepath.Dir(cfg.WorkDir), "outside")
	writeFile(t, filepath.Join(outside, "named.conf"), "outside")
	instance := openInstance(t, cfg)

	if err := os.Rename(cfg.WorkDir, cfg.WorkDir+"-old"); err != nil {
		t.Fatal(err)
	}
	link(t, outside, cfg.WorkDir)
	f, _, err := instance.OpenRead(cfg.WorkDir, cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil || strings.TrimSpace(string(data)) != "approved" {
		t.Fatalf("read after root replacement = %q, %v", data, err)
	}
}
