package bind

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dlukt/namedzone"
)

func TestClassicZoneDraftEditsExactOperands(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, "view \"inside\" { include \"classic.conf\"; };\n")
	conf := filepath.Join(cfg.WorkDir, "classic.conf")
	const before = "// declaration comment\r\n" +
		"zone \"example.test\" {\r\n" +
		"\ttype forward;\r\n" +
		"\tforward /* policy comment */ first;\r\n" +
		"\tforwarders { 192.0.2.1; 2001:db8::1 /* endpoint comment */ port 5353; };\r\n" +
		"\tallow-future \"masked-fixture-value\";\r\n" +
		"};\r\n"
	writeFile(t, conf, before)
	b := openInstance(t, cfg)
	id := ZoneID{View: "inside", Class: "IN", Name: "example.test."}
	change := DraftChange{
		Zone: id, Declaration: DraftEditClassic,
		Classic: &ClassicZoneChange{Type: namedzone.ZoneForward, Settings: map[string][]string{
			"forward": {"only"}, "forwarders": {"192.0.2.1", "[2001:db8::2]:5354"},
		}},
	}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer("first;", "only;", "2001:db8::1 /* endpoint comment */ port 5353",
		"2001:db8::2 port 5354 /* endpoint comment */  ").Replace(before)
	edits := draft.CandidateFiles()
	if len(edits) != 1 || edits[0].Base.Path != conf || edits[0].After != want {
		t.Fatalf("unexpected edited bytes: %+v", edits)
	}
	preview := draft.Preview()
	if !preview.Reconfigure || len(preview.Reload) != 0 ||
		!slices.Equal(preview.Zones, []DraftZone{{ID: id, Kind: namedzone.ZoneForward, Declaration: DraftEditClassic}}) {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	if diff := preview.Files[0].Text; strings.Contains(diff, "masked-fixture-value") || strings.Contains(diff, "endpoint comment") {
		t.Fatalf("diff exposed existing source: %s", diff)
	}
	assertFileText(t, conf, before)

	writeFile(t, conf, strings.Replace(before, "/* endpoint comment */ port 5353", "port 5353 tls \"fixture-profile\"", 1))
	change.Classic.Settings = map[string][]string{"forward": {"only"}}
	draft, err = b.ProposeDraft(t.Context(), change)
	if err != nil || !strings.Contains(draft.CandidateFiles()[0].After, "port 5353 tls \"fixture-profile\"") {
		t.Fatalf("simple edit disrupted the advanced directive: %v", err)
	}
	change.Classic.Settings["forwarders"] = []string{"192.0.2.2"}
	if _, err := b.ProposeDraft(t.Context(), change); !errors.Is(err, ErrClassicZoneOption) {
		t.Fatalf("overwriting an advanced clause returned %v", err)
	}
	change.Classic.Settings = map[string][]string{"forward": {"only; }; include \"other.conf\";"}}
	if _, err := b.ProposeDraft(t.Context(), change); !errors.Is(err, ErrClassicZoneOption) {
		t.Fatalf("an invalid mode returned %v", err)
	}
}

func TestClassicRootDeclarationsAndInViewSource(t *testing.T) {
	cfg := writableConfig(t)
	const config = `view "inside" {
  zone "." { type hint; file "hints"; };
  zone "." { type mirror; primaries { 127.0.0.1; }; };
  zone "." { type redirect; file "redirect.db"; };
};
view "alias" { zone "." { in-view "inside"; }; };
view "outside" { zone "." { type static-stub; server-addresses { 192.0.2.3; }; }; };
`
	writeFile(t, cfg.MainConfig, config)
	b := openInstance(t, cfg)
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	alias := requireZone(t, inv, ZoneID{View: "alias", Class: "IN", Name: "."})
	id := ZoneID{View: "inside", Class: "IN", Name: "."}
	if source, ok := inv.InViewSource(alias); !ok || source.ID != id || source.Type != namedzone.ZoneMirror {
		t.Fatalf("resolution = %+v, %v", source, ok)
	}
	edit := DraftChange{Zone: id, Declaration: DraftEditClassic, Classic: &ClassicZoneChange{
		Type: namedzone.ZoneMirror, Settings: map[string][]string{"primaries": {"127.0.0.2"}},
	}}
	sharedDraft, err := b.ProposeDraft(t.Context(), edit)
	if err != nil {
		t.Fatal(err)
	}
	if zones := sharedDraft.Preview().Zones; !slices.Equal(zones, []DraftZone{
		{ID: alias.ID, Kind: ZoneInView}, {ID: id, Kind: namedzone.ZoneMirror, Declaration: DraftEditClassic},
	}) {
		t.Fatalf("shared configuration preview: %+v", zones)
	}

	removed := DraftChange{Zone: id, Declaration: DraftRemoveClassic, Classic: &ClassicZoneChange{Type: namedzone.ZoneMirror}}
	if _, err := b.ProposeDraft(t.Context(), removed); !errors.Is(err, ErrZoneReferenced) {
		t.Fatalf("removing the aliased mirror returned %v", err)
	}
	removed.Classic.Type = namedzone.ZoneRedirect
	draft, err := b.ProposeDraft(t.Context(), removed)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(config, `zone "." { type redirect; file "redirect.db"; };`, "", 1)
	if files := draft.CandidateFiles(); len(files) != 1 || files[0].After != want {
		t.Fatalf("removal changed a neighboring root declaration: %+v", files)
	}
	removed.Declaration = DraftCreateClassic
	if _, err := b.ProposeDraft(t.Context(), removed); !errors.Is(err, ErrZoneExists) {
		t.Fatalf("creating another redirect returned %v", err)
	}
}

func TestClassicZoneDraftGuardsHintInputs(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, "")
	path := filepath.Join(cfg.WorkDir, "root.hints")
	include := filepath.Join(cfg.WorkDir, "ns-addresses")
	writeFile(t, path, ". 60 IN NS ns.example.\n$INCLUDE ns-addresses\n")
	writeFile(t, include, "ns.example. 60 IN A 192.0.2.1\n")
	b := openInstance(t, cfg)
	change := DraftChange{
		Zone: ZoneID{View: DefaultView, Class: "IN", Name: "."}, Declaration: DraftCreateClassic,
		Classic: &ClassicZoneChange{Type: namedzone.ZoneHint, Settings: map[string][]string{"file": {path}}},
	}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, include} {
		if !slices.ContainsFunc(draft.BaseRevisions(), func(base FileRevision) bool { return base.Path == name && base.Exists }) {
			t.Fatalf("missing revision for %s", name)
		}
	}
	writeFile(t, include, "ns.example. 60 IN A 192.0.2.2\n")
	if _, err := b.ApplyDraft(t.Context(), draft); !errors.Is(err, ErrDraftConflict) {
		t.Fatalf("applying after a hint include changed returned %v", err)
	}
}

func TestClassicZoneRemovesExistingNonRootHint(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, "zone \"old.test\" { type hint; file \"unused.hints\"; };\n")
	b := openInstance(t, cfg)
	change := DraftChange{
		Zone: ZoneID{View: DefaultView, Class: "IN", Name: "old.test."}, Declaration: DraftRemoveClassic,
		Classic: &ClassicZoneChange{Type: namedzone.ZoneHint},
	}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	if files := draft.CandidateFiles(); len(files) != 1 || files[0].After != "\n" {
		t.Fatalf("unexpected removal of ignored hint: %+v", files)
	}
	change.Declaration = DraftCreateClassic
	if _, err := b.ProposeDraft(t.Context(), change); !errors.Is(err, ErrZoneEditTarget) {
		t.Fatalf("creating a non-root hint returned %v", err)
	}
}
