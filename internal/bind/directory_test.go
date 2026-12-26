package bind

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncludePathsFollowWorkingDirectory(t *testing.T) {
	cfg := testConfig(t)
	conf := makeDir(t, cfg.WorkDir, "includes")
	work := makeDir(t, cfg.WorkDir, `named\ work dir`)
	writeFile(t, cfg.MainConfig, `
# This include is relative to the initial working directory.
include /* comment */ "includes/site.conf";
include "root-relative.conf";
`)
	writeFile(t, filepath.Join(conf, "site.conf"), `
options {
	include "includes/dir.conf";
	include "options.conf";
};
`)
	writeFile(t, filepath.Join(conf, "dir.conf"), `directory "named\ work dir";`)
	writeFile(t, filepath.Join(work, "options.conf"), `recursion no;`)
	link(t, filepath.Join(work, "views.conf"), filepath.Join(work, "root-relative.conf"))
	link(t, filepath.Join(cfg.ManagedZonesDir, "zones.conf"), filepath.Join(work, "zones.conf"))
	writeFile(t, filepath.Join(work, "views.conf"), `view "internal" { include "zones.conf"; };`)
	writeFile(t, filepath.Join(cfg.ManagedZonesDir, "zones.conf"), `zone "example.test" { type primary; file "example.db"; };`)

	got, err := openInstance(t, cfg).WorkingDirectory(t.Context())
	if err != nil || got != work {
		t.Fatalf("effective working directory = %q, %v, want %q", got, err, work)
	}
}

func TestIncludesRejectPathsOutsideReadGrants(t *testing.T) {
	cfg := testConfig(t)
	outside := filepath.Join(cfg.StateDir, "outside.conf")
	writeFile(t, outside, "")
	link(t, outside, filepath.Join(cfg.WorkDir, "link.conf"))
	instance := openInstance(t, cfg)
	for _, name := range []string{outside, "link.conf", "../state/outside.conf"} {
		t.Run(name, func(t *testing.T) {
			writeFile(t, cfg.MainConfig, "# comment\ninclude \""+name+"\";\n")
			_, err := instance.WorkingDirectory(t.Context())
			if !errors.Is(err, ErrOutsideRoots) || !strings.Contains(err.Error(), "named.conf:2:1: include") {
				t.Fatalf("include error = %v, want positioned path denial", err)
			}
		})
	}
	writeFile(t, cfg.MainConfig, `options { directory "../state"; };`)
	if _, err := instance.WorkingDirectory(t.Context()); !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("directory error = %v, want %v", err, ErrOutsideRoots)
	}
}

func TestIncludeCycle(t *testing.T) {
	cfg := testConfig(t)
	link(t, cfg.MainConfig, filepath.Join(cfg.WorkDir, "again.conf"))
	writeFile(t, cfg.MainConfig, `include "again.conf";`)
	if _, err := openInstance(t, cfg).WorkingDirectory(t.Context()); !errors.Is(err, errIncludeCycle) {
		t.Fatalf("cycle error = %v, want %v", err, errIncludeCycle)
	}
}
