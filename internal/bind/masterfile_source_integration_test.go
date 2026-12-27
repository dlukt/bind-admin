//go:build bindintegration

package bind

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func testTypedRRsetsAndMasterSource(t *testing.T, tools Tools) {
	cfg := writableConfig(t)
	cfg.Tools = tools
	cfg.Tools.RNDC = "/bin/false"
	writeFile(t, cfg.MainConfig, `zone "example.test" { type primary; file "base.db"; };`)
	path := filepath.Join(cfg.WorkDir, "base.db")
	const base = masterApex + "$GENERATE 1-2 item-$ A 192.0.2.$ ; private comment\r\n" +
		"ns1 A 192.0.2.11\nmail A 192.0.2.12\nservice A 192.0.2.13\nproxy A 192.0.2.14\n"
	writeFile(t, path, base)
	b := openInstance(t, cfg)
	master := testMaster(t, b, cfg.WorkDir, "", path)
	id := master.Zone()
	samples := typedRRsetSamples()
	var changes []RRsetChange
	for _, input := range RRsetInputs {
		owner := strings.ToLower(input.Type) + "-typed"
		if input.Type == "SOA" {
			owner = "@"
		}
		if input.Type == "DS" {
			changes = append(changes, changeRRset(owner, dns.TypeNS, 300, "ns.example.net."))
		}
		key, err := NewRRsetKey(id, owner, input.Type, "")
		if err != nil {
			t.Fatal(err)
		}
		data, err := input.RData(id.Name, samples[input.Type])
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, RRsetChange{RRsetKey: key, TTL: 300, RData: []string{data}})
	}
	changes = append(changes, changeRRset("opaque", 65280, 300, `\# 2 AB09`))
	draft, err := b.ProposeDraft(t.Context(), DraftChange{Zone: id, RRsets: changes})
	if err != nil {
		t.Fatal(err)
	}
	validation, err := b.ValidateDraft(t.Context(), draft)
	if err != nil || !validation.Passed() || len(validation.Checks) != 3 {
		t.Fatalf("BIND validation of typed RRsets = %+v, %v", validation, err)
	}

	source, err := b.EditableMasterSource(master, path)
	if err != nil {
		t.Fatal(err)
	}
	for _, reject := range []bool{false, true} {
		text := strings.Replace(source.Text, "192.0.2.$", "192.0.2.2$", 1)
		if reject {
			text += "bad_name A 192.0.2.22\n"
		}
		draft, err := b.ProposeDraft(t.Context(), DraftChange{Zone: id, MasterSource: &MasterSourceChange{Path: path, Revision: source.Revision, Text: text}})
		if err != nil {
			t.Fatal(err)
		}
		validation, err := b.ValidateDraft(t.Context(), draft)
		if err != nil || validation.Passed() == reject {
			t.Fatalf("BIND validation of source = %+v, %v, want reject %t", validation, err, reject)
		}
		if reject {
			found := false
			for _, check := range validation.Checks {
				for _, result := range check.Diagnostics {
					found = found || result.Source.File == path && result.Source.Line == strings.Count(base, "\n")+1
				}
			}
			if !found {
				t.Fatalf("missing BIND diagnostic on the edited source line: %+v", validation)
			}
		}
	}
	assertFileText(t, path, base)
}
