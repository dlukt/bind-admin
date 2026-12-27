package bind

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSecondaryDraftKeepsTransferFilesUnderBINDControl(t *testing.T) {
	cfg := writableConfig(t)
	const config = `view "inside" {
  zone "existing.test" { type secondary; primaries { 192.0.2.1; }; file "existing.db"; };
};
view "outside" { };
`
	writeFile(t, cfg.MainConfig, config)
	b := openInstance(t, cfg)
	id := ZoneID{View: "inside", Class: "IN", Name: "replica.test."}
	change := DraftChange{
		Zone: id, Declaration: DraftCreateSecondary,
		Secondary: &SecondaryOptions{
			Primaries: []string{"192.0.2.2:5353", "[2001:db8::1]:5353", "transfer-servers"},
			File:      new("replica.raw"),
		},
	}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.ManagedZonesDir, "replica.raw")
	edits := draft.CandidateFiles()
	if len(edits) != 1 || edits[0].Base.Path != cfg.MainConfig ||
		!strings.Contains(edits[0].After, `primaries { 192.0.2.2 port 5353; 2001:db8::1 port 5353; "transfer-servers"; };`) {
		t.Fatalf("unexpected secondary edits: %+v", edits)
	}
	for _, guarded := range []string{path, path + ".jnl"} {
		if !slices.Contains(draft.BaseRevisions(), FileRevision{Path: guarded}) {
			t.Fatalf("missing absence guard for %s", guarded)
		}
		if _, err := os.Stat(guarded); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("preview touched a transfer file: %v", err)
		}
	}
	assertFileText(t, cfg.MainConfig, config)
	writeFile(t, path+".jnl", "created since preview")
	if _, err := b.ApplyDraft(t.Context(), draft); !errors.Is(err, ErrDraftConflict) {
		t.Fatalf("applying after a journal appeared returned %v", err)
	}
	assertFileText(t, cfg.MainConfig, config)

	for _, file := range []string{
		"replica.raw", filepath.Join(t.TempDir(), "outside.raw"),
		filepath.Join(cfg.WorkDir, "existing.db.jnl"), cfg.MainConfig,
	} {
		change.Secondary.File = &file
		if _, err := b.ProposeDraft(t.Context(), change); !errors.Is(err, ErrSecondaryFile) {
			t.Errorf("unsafe transfer file %s was allowed: %v", file, err)
		}
	}
}

func TestSecondaryEditKeepsAdvancedPrimaryList(t *testing.T) {
	cfg := writableConfig(t)
	const config = `zone "example.test." {
	type slave;
	masters { 192.0.2.53 key "private-key-reference"; };
	future-option "private-unknown-value";
}; // keep the declaration comment
`
	writeFile(t, cfg.MainConfig, config)
	b := openInstance(t, cfg)
	id, err := NewZoneID("", "", "example.test.")
	if err != nil {
		t.Fatal(err)
	}
	change := DraftChange{
		Zone: id, Declaration: DraftEditSecondary, Secondary: &SecondaryOptions{File: new("replica.raw")},
	}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(config, "}; // keep", "\tfile \""+filepath.Join(cfg.ManagedZonesDir, "replica.raw")+"\";\n}; // keep", 1)
	if files := draft.CandidateFiles(); len(files) != 1 || files[0].After != want {
		t.Fatalf("editing the file did not preserve the advanced list or surrounding configuration: %+v", files)
	}
	diff := draft.Preview().Files[0].Text
	if strings.Contains(diff, "private-key-reference") || strings.Contains(diff, "private-unknown-value") {
		t.Fatal("preview exposed private configuration")
	}
	change.Secondary.Primaries = []string{"192.0.2.54"}
	if _, err := b.ProposeDraft(t.Context(), change); !errors.Is(err, ErrSecondaryPrimaries) {
		t.Fatalf("endpoint form could replace an advanced list: %v", err)
	}
}

func TestSecondaryEditAcceptsAndPreservesPrimaryListTrivia(t *testing.T) {
	cfg := writableConfig(t)
	const config = `zone "example.test." {
	type secondary;
	primaries {
		192.0.2.53 /* private address note */ ;
		2001:db8::1 port 5353 /* private port note */ ;
		// keep this line
	};
};
`
	writeFile(t, cfg.MainConfig, config)
	b := openInstance(t, cfg)
	id := ZoneID{View: DefaultView, Class: "IN", Name: "example.test."}
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	values, editable := requireZone(t, inv, id).SecondaryPrimaryInputs()
	if !editable || !slices.Equal(values, []string{"192.0.2.53", "[2001:db8::1]:5353"}) {
		t.Fatalf("simple list was not editable: %v, %v", values, editable)
	}
	change := DraftChange{
		Zone: id, Declaration: DraftEditSecondary, Secondary: &SecondaryOptions{
			Primaries: []string{"192.0.2.53", "[2001:db8::2]:5354", "other-primaries"},
		},
	}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	updated := draft.CandidateFiles()[0].After
	for _, text := range []string{
		"192.0.2.53 /* private address note */ ;", "2001:db8::2 port 5354", "/* private port note */", "// keep this line", `"other-primaries";`,
	} {
		if !strings.Contains(updated, text) {
			t.Errorf("missing BIND configuration %q in %s", text, updated)
		}
	}
	visible := draft.Preview().Files[0].Text
	if strings.Contains(visible, "private address note") || strings.Contains(visible, "private port note") {
		t.Fatal("preview exposed private comments")
	}
	change.Secondary.Primaries = []string{"192.0.2.53"}
	draft, err = b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	updated = draft.CandidateFiles()[0].After
	if strings.Contains(updated, "2001:db8::1") || !strings.Contains(updated, "/* private port note */") {
		t.Fatalf("removing a primary discarded adjacent comments or left operands: %s", updated)
	}
}
