package bind

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

func transactionTestConfig(t *testing.T) Config {
	t.Helper()
	cfg := writableConfig(t)
	cfg.Tools.CheckConf = "/bin/true"
	cfg.Tools.CheckZone = "/bin/true"
	cfg.Tools.RNDC = "/bin/false"
	return cfg
}

func TestDraftApplyAfterWaitingForInstanceLock(t *testing.T) {
	cfg := transactionTestConfig(t)
	const config = `zone "example.test" { type primary; file "base.db"; };`
	const before = masterApex + "www A 192.0.2.2\n"
	changed := strings.Replace(masterApex, "hostmaster 1", "hostmaster 7", 1) + "www A 192.0.2.3\n"
	master := filepath.Join(cfg.WorkDir, "base.db")
	writeFile(t, cfg.MainConfig, config)
	writeFile(t, master, before)
	first, second := openInstance(t, cfg), openInstance(t, cfg)
	rrset := changeRRset("www", dns.TypeA, 300, "192.0.2.20")
	draft, err := second.ProposeDraft(t.Context(), DraftChange{Zone: ZoneID{Name: "example.test"}, RRsets: []RRsetChange{rrset}})
	if err != nil {
		t.Fatal(err)
	}
	// The draft must retain the edits whose preview was accepted.
	rrset.RData[0] = "192.0.2.45"

	state, err := first.openFileTransactionState(true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	lock, err := lockFileTransactions(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err := second.ApplyDraft(ctx, draft); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second handle bypassed the first handle's lock: %v", err)
	}
	assertFileText(t, master, before)

	otherConfig := cfg
	otherConfig.Unit = "named@other.service"
	other := openInstance(t, otherConfig)
	otherState, err := other.openFileTransactionState(true)
	if err != nil {
		t.Fatal(err)
	}
	defer otherState.Close()
	otherCtx, cancelOther := context.WithTimeout(t.Context(), time.Second)
	defer cancelOther()
	otherLock, err := lockFileTransactions(otherCtx, otherState)
	if err != nil {
		t.Fatalf("a distinct unit shared the first instance lock: %v", err)
	}
	defer otherLock.Close()

	writeFile(t, master, changed)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	result, err := second.ApplyDraft(t.Context(), draft)
	if !errors.Is(err, ErrDraftConflict) || result.TransactionID != "" || result.Conflict == nil ||
		!result.Conflict.Validation.Passed() || len(result.Conflict.Files) != 1 {
		t.Fatalf("stale draft returned %+v, %v", result, err)
	}
	assertProposedSerial(t, *result.Conflict, ZoneID{View: DefaultView, Class: "IN", Name: "example.test."}, 8)
	diff := result.Conflict.Files[0].Text
	if !strings.Contains(diff, "192.0.2.3\n") || !strings.Contains(diff, "192.0.2.20\n") || strings.Contains(diff, "192.0.2.45") {
		t.Fatalf("fresh preview used unexpected records: %s", diff)
	}
	assertFileText(t, master, changed)
}

func TestDraftApplyRechecksRetargetedRemovedMaster(t *testing.T) {
	cfg := transactionTestConfig(t)
	const config = `zone "old.test" { type primary; file "alias.db"; };`
	writeFile(t, cfg.MainConfig, config)
	old, next := filepath.Join(cfg.WorkDir, "old.db"), filepath.Join(cfg.WorkDir, "next.db")
	alias := filepath.Join(cfg.WorkDir, "alias.db")
	writeFile(t, old, masterApex)
	writeFile(t, next, masterApex)
	link(t, old, alias)
	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(), DraftChange{Zone: ZoneID{Name: "old.test"}, Declaration: DraftRemove})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	link(t, next, alias)
	result, err := b.ApplyDraft(t.Context(), draft)
	if !errors.Is(err, ErrDraftConflict) || result.Conflict == nil {
		t.Fatalf("retargeted retained masterfile returned %+v, %v", result, err)
	}
	assertFileText(t, cfg.MainConfig, config)
	assertFileText(t, old, masterApex)
	assertFileText(t, next, masterApex)
}

func TestDraftApplyRejectsFailedValidation(t *testing.T) {
	cfg := transactionTestConfig(t)
	cfg.Tools.CheckConf = "/bin/false"
	const config = "options { recursion no; };\n"
	writeFile(t, cfg.MainConfig, config)
	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(), DraftChange{
		Zone: ZoneID{Name: "new.test"}, Declaration: DraftCreate, MasterFile: "created.db", MasterText: masterApex,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := b.ApplyDraft(t.Context(), draft)
	if !errors.Is(err, ErrDraftValidation) || len(result.Validation.Checks) != 1 ||
		result.Validation.Passed() || result.TransactionID != "" {
		t.Fatalf("rejected apply returned %+v, %v", result, err)
	}
	if record, err := b.PendingFileTransaction(); err != nil || record != nil {
		t.Fatalf("rejected candidate left recovery state: %+v, %v", record, err)
	}
	if _, err := os.Lstat(filepath.Join(cfg.ManagedZonesDir, "created.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected candidate created a masterfile: %v", err)
	}
	assertFileText(t, cfg.MainConfig, config)
}

func TestDraftFileTransactionRecoveryBetweenReplacements(t *testing.T) {
	cfg := transactionTestConfig(t)
	const config = "options { recursion no; };\n"
	writeFile(t, cfg.MainConfig, config)
	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(), DraftChange{
		Zone: ZoneID{Name: "new.test"}, Declaration: DraftCreate, MasterFile: "created.db", MasterText: masterApex,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := b.openFileTransactionState(true)
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	lock, err := lockFileTransactions(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	validation, err := b.ValidateDraft(t.Context(), draft)
	if err != nil || !validation.Passed() {
		t.Fatalf("validate fixture: %+v, %v", validation, err)
	}
	tx, err := b.prepareFileTransaction(t.Context(), state, draft, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.close()
	if err := syncDirectory(state); err != nil {
		t.Fatal(err)
	}
	for i := range tx.targets {
		if err := tx.targets[i].stageFile(); err != nil {
			t.Fatal(err)
		}
	}
	if replaced, err := b.replaceDraftFile(&tx.targets[0]); err != nil || !replaced {
		t.Fatalf("first replacement: %v, %v", replaced, err)
	}
	assertFileText(t, filepath.Join(cfg.ManagedZonesDir, "created.db"), masterApex)
	assertFileText(t, cfg.MainConfig, config)

	// A second rename fails because an external writer has changed its base.
	// Closing the lock here models exit before the transaction can finish.
	const external = config + "// external edit\n"
	writeFile(t, cfg.MainConfig, external)
	if replaced, err := b.replaceDraftFile(&tx.targets[1]); !errors.Is(err, ErrDraftConflict) || replaced {
		t.Fatalf("stale second replacement: %v, %v", replaced, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}

	reopened := openInstance(t, cfg)
	record, err := reopened.PendingFileTransaction()
	if err != nil || record == nil || record.ID != tx.record.ID || len(record.Files) != 2 {
		t.Fatalf("restart did not find the transaction: %+v, %v", record, err)
	}
	entries := record.Files
	if entries[0].Before != nil || entries[0].Replacement.SHA256 != digestText(masterApex) ||
		entries[1].Before == nil || entries[1].Before.SHA256 != digestText(config) ||
		entries[1].Before.Metadata.Mode != 0o600 {
		t.Fatalf("recovery record lacks base and replacement details: %+v", entries)
	}
	recovery := filepath.Join(cfg.StateDir, "bind-transactions-"+cfg.Unit, "pending")
	assertFileText(t, filepath.Join(recovery, entries[1].Before.Name), config)
	assertFileMode(t, recovery, 0o700)
	assertFileMode(t, filepath.Join(recovery, entries[1].Before.Name), 0o600)
	assertFileMode(t, filepath.Join(recovery, transactionManifest), 0o600)
	if _, err := reopened.ApplyDraft(t.Context(), draft); !errors.Is(err, ErrFileTransactionPending) {
		t.Fatalf("apply proceeded with incomplete state: %v", err)
	}
	assertFileText(t, cfg.MainConfig, external)
}

func TestDraftApplyPreservesModeAndAccessACL(t *testing.T) {
	cfg := transactionTestConfig(t)
	cfg.Tools.RNDC = filepath.Join(cfg.WorkDir, "test-rndc")
	writeExecutable(t, cfg.Tools.RNDC, `#!/bin/sh
printf '%s\n' "rndc: 'zonestatus' failed: not found" >&2
exit 1
`)
	master := filepath.Join(cfg.ManagedZonesDir, "base.db")
	writeFile(t, cfg.MainConfig, "zone \"example.test\" { type primary; file \""+master+"\"; };\n")
	writeFile(t, master, masterApex+"www A 192.0.2.2\n")
	original, err := os.Open(master)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()

	// Linux POSIX access ACL with a read-only entry for an additional user.
	var raw bytes.Buffer
	entries := []struct {
		Tag, Perm uint16
		ID        uint32
	}{
		{0x01, 6, ^uint32(0)},               // owner
		{0x02, 4, uint32(os.Geteuid()) + 1}, // named user
		{0x04, 0, ^uint32(0)},               // owning group
		{0x10, 4, ^uint32(0)},               // mask
		{0x20, 0, ^uint32(0)},               // other
	}
	if err := binary.Write(&raw, binary.LittleEndian, uint32(2)); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(&raw, binary.LittleEndian, entries); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fsetxattr(int(original.Fd()), accessACL, raw.Bytes(), 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) {
			t.Skip("fixture filesystem does not support POSIX ACLs")
		}
		t.Fatal(err)
	}
	info, err := original.Stat()
	if err != nil {
		t.Fatal(err)
	}
	before, err := inspectFileMetadata(original, info)
	if err != nil {
		t.Fatal(err)
	}
	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(), DraftChange{Zone: ZoneID{Name: "example.test"}, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.20")}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := b.ApplyDraft(t.Context(), draft)
	if err != nil || result.TransactionID == "" {
		t.Fatalf("apply ACL-bearing file: %+v, %v", result, err)
	}
	installed, err := os.Open(master)
	if err != nil {
		t.Fatal(err)
	}
	defer installed.Close()
	newInfo, err := installed.Stat()
	if err != nil {
		t.Fatal(err)
	}
	after, err := inspectFileMetadata(installed, newInfo)
	if err != nil {
		t.Fatal(err)
	}
	if after.Mode != before.Mode || after.UID != before.UID || after.GID != before.GID || !bytes.Equal(after.ACL, before.ACL) {
		t.Fatalf("metadata changed from %+v to %+v", before, after)
	}
	if os.SameFile(info, newInfo) {
		t.Fatal("app changed the original inode instead of replacing it")
	}
	if data, err := io.ReadAll(original); err != nil || string(data) != masterApex+"www A 192.0.2.2\n" {
		t.Fatalf("reader of old inode saw %q, %v", data, err)
	}
	assertFileText(t, master, strings.Replace(masterApex, "hostmaster 1", "hostmaster 2", 1)+"www A 192.0.2.20\n")
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %04o, want %04o", path, got, want)
	}
}
