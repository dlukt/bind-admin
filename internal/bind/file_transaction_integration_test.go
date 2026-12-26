//go:build bindintegration

package bind

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func testDraftApplyWithBIND(t *testing.T, tools Tools) {
	cfg := transactionTestConfig(t)
	cfg.Tools.CheckConf, cfg.Tools.CheckZone = tools.CheckConf, tools.CheckZone
	const config = "options { recursion no; };\nzone \"old.test\" { type primary; file \"old.db\"; };\n"
	const originalMode = 0o640

	// Give BIND a readable but ungranted old masterfile and use a symlink
	// to the actual configuration file authorized for replacement.
	masterDir := t.TempDir()
	cfg.ReadRoots = append(cfg.ReadRoots, masterDir)
	actualConfig := filepath.Join(cfg.WorkDir, "actual.conf")
	link(t, actualConfig, cfg.MainConfig)
	writeFile(t, actualConfig, config)
	if err := os.Chmod(actualConfig, originalMode); err != nil {
		t.Fatal(err)
	}
	cfg.WorkDir = masterDir
	old := filepath.Join(masterDir, "old.db")
	writeFile(t, old, masterApex)
	if err := os.Chmod(cfg.ManagedZonesDir, os.ModeSetgid|0o750); err != nil {
		t.Fatal(err)
	}

	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(),
		DraftChange{Zone: ZoneID{Name: "new.test"}, Declaration: DraftCreate, MasterFile: "created.db", MasterText: masterApex},
		DraftChange{Zone: ZoneID{Name: "old.test"}, Declaration: DraftRemove},
	)
	if err != nil {
		t.Fatal(err)
	}
	result, err := b.ApplyDraft(t.Context(), draft)
	if err != nil || result.TransactionID == "" || !result.Validation.Passed() {
		t.Fatalf("checked transaction = %+v, %v", result, err)
	}
	if len(result.Validation.Checks) != 3 {
		t.Fatalf("expected the configuration, load and zone checks: %+v", result.Validation.Checks)
	}
	if target, err := os.Readlink(cfg.MainConfig); err != nil || target != actualConfig {
		t.Fatalf("configuration symlink was replaced: %q, %v", target, err)
	}
	assertFileMode(t, actualConfig, originalMode)
	created := filepath.Join(cfg.ManagedZonesDir, "created.db")
	assertFileText(t, created, masterApex)
	assertFileMode(t, created, 0o640)
	dirInfo, err := os.Stat(cfg.ManagedZonesDir)
	if err != nil {
		t.Fatal(err)
	}
	fileInfo, err := os.Stat(created)
	if err != nil {
		t.Fatal(err)
	}
	dirOwner := dirInfo.Sys().(*syscall.Stat_t)
	fileOwner := fileInfo.Sys().(*syscall.Stat_t)
	if int(fileOwner.Uid) != os.Geteuid() || fileOwner.Gid != dirOwner.Gid {
		t.Fatalf("created masterfile owner %d:%d, want %d:%d", fileOwner.Uid, fileOwner.Gid, os.Geteuid(), dirOwner.Gid)
	}
	assertFileText(t, old, masterApex)

	store := filepath.Join(cfg.StateDir, "bind-transactions-"+cfg.Unit)
	archive := filepath.Join(store, result.TransactionID)
	assertFileMode(t, store, 0o700)
	assertFileMode(t, archive, 0o700)
	assertFileMode(t, filepath.Join(archive, "before-2"), 0o600)
	assertFileMode(t, filepath.Join(archive, "before-3"), 0o600)
	assertFileText(t, filepath.Join(archive, "before-2"), config)
	assertFileText(t, filepath.Join(archive, "before-3"), masterApex)
	if record, err := b.PendingFileTransaction(); err != nil || record != nil {
		t.Fatalf("finished transaction remains open: %+v, %v", record, err)
	}
	if output, err := b.runner.runCaptured(t.Context(), cfg.WorkDir, nil, tools.CheckConf, "-z", cfg.MainConfig); err != nil {
		t.Fatalf("BIND rejected installed files: %v\n%s%s", err, output.stdout, output.stderr)
	}
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	oldID, _ := NewZoneID("", "IN", "old.test")
	newID, _ := NewZoneID("", "IN", "new.test")
	if len(inventory.FindZones(oldID)) != 0 || len(inventory.FindZones(newID)) != 1 {
		t.Fatalf("unexpected installed zones: %+v", inventory.Zones)
	}
}
