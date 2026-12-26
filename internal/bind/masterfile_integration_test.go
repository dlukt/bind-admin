//go:build bindintegration

package bind

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestIsolatedBindMasterFiles(t *testing.T) {
	if os.Getenv("BIND_FIXTURE_DIR") == "" {
		t.Skip("run with the isolated BIND fixture through make test-bind")
	}
	cfg := testConfig(t)
	if os.Getenv("BIND_TEST_VARIANT") == "isc" {
		cfg.Tools.CheckZone = "/usr/local/bin/named-checkzone"
	}
	main := filepath.Join(cfg.ManagedZonesDir, "main")
	child := filepath.Join(cfg.ManagedZonesDir, "a child")
	leaf := filepath.Join(cfg.WorkDir, "leaf")
	writeFile(t, main, `$ORIGIN example.test.
$TTL 5m
@ SOA ns hostmaster (
    1 ; serial
    1h 15m 1w 5m ) ; SOA comment
@ NS ns
ns A 192.0.2.1
start A 192.0.2.2
$INCLUDE "../managed/a child" branch
    TXT "included file did not change owner"
$ORIGIN branch
$GENERATE 1-2 test-$ A 192.0.2.$
$GENERATE 1024-1025 ${0,3,n} AAAA 2001:db8::${0,4,x}
$GENERATE 1-2 mx-$ MX "10 mail"
$GENERATE 1-2 txt-$ TXT "\"\$-$-$$\""
$GENERATE 0-1 host-${-1} A 192.0.2.7
$GENERATE 1-3 signed-$ TXT "\"${-2,3,d} ${-2,4,x} ${0,6,n}\""
sample TYPE1 \# 4 C0000203
tail A 192.0.2.4
"quoted owner" TXT "label with space"
(nested TXT ("one" ("two"))) ; outer group
`)
	writeFile(t, child, `$TTL 12m
mail A 192.0.2.5
$INCLUDE leaf nested
`)
	writeFile(t, leaf, "a TXT \"relative to named working directory\"\n")

	b := openInstance(t, cfg)
	compareMasterWithBIND(t, b, cfg, main)
	base := testMaster(t, b, cfg.WorkDir, "", main)
	edits, err := b.ProposeRRsetEdits(t.Context(), base,
		changeRRset("@", dns.TypeSOA, 300, "ns hostmaster 2 1h 15m 1w 5m"),
		changeRRset("mail.branch", dns.TypeA, 720, "192.0.2.55"),
		changeRRset("sample.branch", dns.TypeA, 720, "192.0.2.33"),
		changeRRset("tail.branch", dns.TypeA, 200, "192.0.2.44"),
		changeRRset("new.branch", dns.TypeTXT, 200, `"comment ; data"`),
		changeRRset("nested.branch", dns.TypeTXT, 720, `"changed" ("two")`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(edits) != 2 || !strings.Contains(string(edits[0].After), "; serial") ||
		!strings.Contains(string(edits[0].After), "$GENERATE 1-2 test-$ A 192.0.2.$") {
		t.Fatalf("unexpected text edits: %+v", edits)
	}
	for _, edit := range edits {
		writeFile(t, edit.Path, string(edit.After))
	}
	compareMasterWithBIND(t, b, cfg, main)
}

func compareMasterWithBIND(t *testing.T, b *Instance, cfg Config, path string) {
	t.Helper()
	master := testMaster(t, b, cfg.WorkDir, "", path)
	if err := master.Validate(); err != nil {
		t.Fatal(err)
	}
	dump, err := b.runner.run(t.Context(), cfg.WorkDir, cfg.Tools.CheckZone, "-i", "none", "-D", master.Zone().Name, path)
	if err != nil {
		t.Fatalf("named-checkzone rejected the masterfile: %v", err)
	}
	loaded, err := scanMasterFile(t.Context(), master.Zone(), path, func(_ string, _ int64) (string, string, error) {
		return path, dump.stdout, nil
	})
	if err != nil {
		t.Fatalf("parse named-checkzone output: %v", err)
	}

	fromBIND := make(map[RRsetKey][]dns.RR)
	for _, entry := range loaded.records {
		key := rrsetKey(entry.rr)
		fromBIND[key] = append(fromBIND[key], entry.rr)
	}
	if len(master.records) != len(loaded.records) {
		t.Fatalf("loaded %d records, BIND loaded %d", len(master.records), len(loaded.records))
	}
	for _, entry := range master.records {
		key := rrsetKey(entry.rr)
		remaining := fromBIND[key]
		i := slices.IndexFunc(remaining, func(rr dns.RR) bool { return sameMasterRR(entry.rr, rr) })
		if i < 0 {
			t.Errorf("BIND output has no record matching %s", entry.rr)
			continue
		}
		fromBIND[key] = slices.Delete(remaining, i, i+1)
	}
}
