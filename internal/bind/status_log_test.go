package bind

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStatusLogReadsBoundedAuthorizedFile(t *testing.T) {
	cfg := testConfig(t)
	cfg.StatusLog = filepath.Join(cfg.WorkDir, "named.log")
	content := "zone old.test/IN: not loaded due to errors.\n"
	content += strings.Repeat("ignored diagnostics\n", statusLogLimit/20)
	content += `26-Dec-2026 12:00:01.100 zone example.test/IN: loading from master file hidden-path failed: syntax error
26-Dec-2026 12:00:01.100 zone example.test/IN: not loaded due to errors.
2026-12-26T12:01:00Z zone example.test/IN/local (unsigned): transferred serial 0: TSIG 'private'
2026-12-26T12:02:00Z xfer-in: info: 0xabcd: transfer of 'example.test/IN/local (unsigned)' from 127.0.0.1#15353: Transfer status: timed out
2026-12-26T12:03:00Z xfer-in: info: zone other.test/IN/local: transferred serial 4294967295: TSIG 'private'
2026-12-26T12:04:00Z zone other.test/IN/local: not loaded due to errors.`
	writeFile(t, cfg.StatusLog, content)
	log, err := openInstance(t, cfg).ReadStatusLog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	inventory := &Inventory{zones: map[ZoneID][]int{
		{View: DefaultView, Class: "IN", Name: "example.test."}: {0},
		{View: "local", Class: "IN", Name: "example.test."}:     {1},
		{View: "local", Class: "IN", Name: "other.test."}:       {2},
	}}
	events := log.ZoneEvents(inventory)
	implicit := events[ZoneID{View: DefaultView, Class: "IN", Name: "example.test."}]
	local := events[ZoneID{View: "local", Class: "IN", Name: "example.test."}]
	other := events[ZoneID{View: "local", Class: "IN", Name: "other.test."}]
	if len(events) != 3 || implicit.LoadError.Reason != "Syntax" || implicit.LoadError.Time != "26-Dec-2026 12:00:01.100" ||
		!local.Transfer.Failed || local.Transfer.Time != "2026-12-26T12:02:00Z" ||
		other.Transfer.Serial == nil || *other.Transfer.Serial != 4294967295 || other.LoadError.Reason != "" {
		t.Fatalf("unexpected bounded log projection %+v", events)
	}

	outside := filepath.Join(t.TempDir(), "private.log")
	writeFile(t, outside, content)
	cfg.StatusLog = filepath.Join(cfg.WorkDir, "outside-link")
	if err := os.Symlink(outside, cfg.StatusLog); err != nil {
		t.Fatal(err)
	}
	if _, err := openInstance(t, cfg).ReadStatusLog(t.Context()); !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("status log symlink error = %v, want %v", err, ErrOutsideRoots)
	}
}

func TestStatusLogKeepsAmbiguousLabelsOutOfZoneEvents(t *testing.T) {
	cfg := testConfig(t)
	cfg.StatusLog = filepath.Join(cfg.WorkDir, "named.log")
	writeFile(t, cfg.StatusLog, "zone example.test/IN/local (unsigned): not loaded due to errors.\n"+
		"zone example.test/IN/local: not loaded due to errors.\n"+
		"zone foo/IN/name.test/IN/local: not loaded due to errors.\n")
	log, err := openInstance(t, cfg).ReadStatusLog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	inventory := &Inventory{zones: map[ZoneID][]int{
		{View: "local", Class: "IN", Name: "example.test."}:            {0},
		{View: "local (unsigned)", Class: "IN", Name: "example.test."}: {1},
		{View: "name.test/IN/local", Class: "IN", Name: "foo."}:        {2},
		{View: "local", Class: "IN", Name: "foo/in/name.test."}:        {3},
	}}
	events := log.ZoneEvents(inventory)
	for id, entry := range events {
		if id.View != "local" || id.Name != "example.test." || entry.LoadError.Position != 2 {
			t.Errorf("zone %v received unexpected event %+v", id, entry)
		}
	}
	if len(events) != 1 {
		t.Fatalf("got %d associated zones, want one", len(events))
	}
}
