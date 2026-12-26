package bind

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestDraftComposesDeclarationsAndRRsets(t *testing.T) {
	cfg := writableConfig(t)
	const confidential = "disabled-config-password"
	const adjacentSecret = "control-channel-secret"
	const static = "zone \"old.test\" { type primary; file \"old.db\"; future-option \"" + confidential + "\"; };"
	const config = `include "options.conf";
view "inside" {
  zone "example.test" { type primary; file "inside.db"; };
  ` + static + ` // ` + adjacentSecret + `
};
view "outside" { zone "example.test" { type primary; file "outside.db"; }; };
view "shared" { zone "example.test" { in-view "inside"; }; };
key "control" { secret "` + adjacentSecret + `"; };
`
	const options = "options { recursion no; };\n"
	const original = masterApex + "www A 192.0.2.2 ; private-master-comment\n" +
		"$INCLUDE \"records.db\"\nunchanged A 192.0.2.77\n" +
		"message TXT ( \"private-TXT-first\"\n  \"private-TXT-second\" )\n"
	const child = "mail A 192.0.2.3\n"
	const imported = masterApex + "imported A 192.0.2.4\n"
	const initial = masterApex + "created A 192.0.2.5\n"
	writeFile(t, cfg.MainConfig, config)
	for name, text := range map[string]string{
		"options.conf": options, "inside.db": original, "records.db": child,
		"old.db": "an unreadable masterfile awaiting removal", "import.db": imported,
		"outside.db": masterApex,
	} {
		writeFile(t, filepath.Join(cfg.WorkDir, name), text)
	}
	cfg.Tools.RNDC = filepath.Join(cfg.WorkDir, "draft-rndc")
	writeFile(t, cfg.Tools.RNDC, `#!/bin/sh
case "$*" in
'zonestatus example.test. IN inside') printf '%s\n' 'name: example.test.' 'type: primary' 'serial: 0' 'secure: no' ;;
'zonestatus old.test. IN inside') printf '%s\n' 'rndc-private-diagnostic' >&2; exit 1 ;;
*) exit 99 ;;
esac
`)
	if err := os.Chmod(cfg.Tools.RNDC, 0o700); err != nil {
		t.Fatal(err)
	}
	b := openInstance(t, cfg)
	inside := ZoneID{View: "inside", Class: "IN", Name: "example.test."}
	created := ZoneID{View: "inside", Class: "IN", Name: "create.test."}
	draft, err := b.ProposeDraft(t.Context(),
		DraftChange{Zone: inside, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.20")}},
		DraftChange{Zone: created, Declaration: DraftCreate, MasterFile: "new.db", MasterText: initial},
		DraftChange{Zone: ZoneID{View: "inside", Name: "IMPORT.test"}, Declaration: DraftImport, MasterFile: "import.db"},
		DraftChange{Zone: ZoneID{View: "inside", Name: "old.test"}, Declaration: DraftRemove},
		DraftChange{Zone: ZoneID{View: "inside", Name: "EXAMPLE.TEST"}, RRsets: []RRsetChange{
			changeRRset("mail", dns.TypeA, 300, "192.0.2.30"),
			changeRRset("message", dns.TypeTXT, 300, `"private-TXT-after"`),
		}},
		DraftChange{Zone: created, RRsets: []RRsetChange{changeRRset("created", dns.TypeA, 300, "192.0.2.50")}},
	)
	if err != nil {
		t.Fatal(err)
	}
	newPath := filepath.Join(cfg.ManagedZonesDir, "new.db")
	bases := make(map[string]FileRevision)
	for _, revision := range draft.BaseRevisions() {
		bases[revision.Path] = revision
	}
	for path, text := range map[string]string{
		cfg.MainConfig: config, filepath.Join(cfg.WorkDir, "options.conf"): options,
		filepath.Join(cfg.WorkDir, "inside.db"): original, filepath.Join(cfg.WorkDir, "records.db"): child,
		filepath.Join(cfg.WorkDir, "import.db"): imported, filepath.Join(cfg.WorkDir, "old.db"): "an unreadable masterfile awaiting removal",
	} {
		if got := bases[path]; !got.Exists || got.Digest != sha256.Sum256([]byte(text)) {
			t.Errorf("base snapshot of %s did not match the file", path)
		}
		assertFileText(t, path, text)
	}
	if len(bases) != 7 || bases[newPath] != (FileRevision{Path: newPath}) {
		t.Fatalf("base revisions do not include the expected sources: %v", bases)
	}
	if _, err := os.Stat(newPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("preview created the masterfile: %v", err)
	}
	files := make(map[string]string)
	for _, edit := range draft.CandidateFiles() {
		files[edit.Base.Path] = edit.After
	}
	if len(files) != 4 {
		t.Fatalf("got %d candidate files, want four", len(files))
	}
	addedZones := primaryDeclaration(created, `"`+newPath+`"`, []byte("\n"), 1, "\t") +
		primaryDeclaration(ZoneID{View: "inside", Class: "IN", Name: "import.test."}, `"`+filepath.Join(cfg.WorkDir, "import.db")+`"`, []byte("\n"), 1, "\t")
	wantConfig := strings.Replace(config, static, "", 1)
	wantConfig = strings.Replace(wantConfig, "};\nview \"outside\"", addedZones+"};\nview \"outside\"", 1)
	if got := files[cfg.MainConfig]; got != wantConfig {
		t.Fatalf("candidate configuration = %q, want %q", got, wantConfig)
	}
	if got := files[newPath]; got != strings.Replace(initial, "192.0.2.5", "192.0.2.50", 1) {
		t.Fatalf("candidate did not combine creation and record editing: %q", got)
	}
	if want := strings.Replace(child, "192.0.2.3", "192.0.2.30", 1); files[filepath.Join(cfg.WorkDir, "records.db")] != want {
		t.Fatal("candidate did not edit the included record")
	}
	if got := files[filepath.Join(cfg.WorkDir, "inside.db")]; !strings.Contains(got, `"private-TXT-after"`) || !strings.Contains(got, "192.0.2.20 ; private-master-comment") {
		t.Fatal("candidate did not retain the exact edited records and comments")
	}

	preview := draft.Preview()
	if !preview.Reconfigure || !slices.Equal(preview.Reload, []ZoneID{inside}) || !slices.Equal(preview.Views, []DraftView{{"inside", "IN"}, {"shared", "IN"}}) {
		t.Fatalf("views or planned activation are wrong: %+v", preview)
	}
	if len(preview.Zones) != 5 || preview.Zones[1].ID != inside || preview.Zones[1].ActiveSerial == nil || *preview.Zones[1].ActiveSerial != 0 ||
		!preview.Zones[3].SerialRelevant || preview.Zones[3].ActiveSerial != nil || preview.Zones[3].ProposedSerial != nil {
		t.Fatalf("affected zones or optional serials are wrong: %+v", preview.Zones)
	}
	assertProposedSerial(t, preview, created, 1)
	assertProposedSerial(t, preview, inside, 2)
	assertProposedSerial(t, preview, ZoneID{View: "inside", Class: "IN", Name: "import.test."}, 1)
	assertProposedSerial(t, preview, ZoneID{View: "shared", Class: "IN", Name: "example.test."}, 2)
	*preview.Zones[1].ProposedSerial = 999
	assertProposedSerial(t, draft.Preview(), inside, 2)
	var visible strings.Builder
	for _, diff := range preview.Files {
		visible.WriteString(diff.Text)
	}
	for _, want := range []string{`zone "old.test"`, `zone "create.test."`, `zone "import.test."`, "192.0.2.20", "192.0.2.30", "192.0.2.50", "TXT ( [redacted]"} {
		if !strings.Contains(visible.String(), want) {
			t.Errorf("preview is missing %q", want)
		}
	}
	for _, hidden := range []string{confidential, adjacentSecret, "private-master", "private-TXT", "rndc-private", "192.0.2.77"} {
		if strings.Contains(visible.String(), hidden) {
			t.Errorf("preview exposed unavailable text matching %q", hidden)
		}
	}
}

func TestDraftRejectsConflictingSourcesAndSkipsNoop(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, `zone "example.test" { type primary; file "base.db"; };`)
	base := filepath.Join(cfg.WorkDir, "base.db")
	writeFile(t, base, masterApex+"www A 192.0.2.2\n")
	b := openInstance(t, cfg)
	current := ZoneID{Name: "example.test"}
	edit := DraftChange{Zone: current, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.20")}}
	remove := DraftChange{Zone: current, Declaration: DraftRemove}
	create := DraftChange{Zone: ZoneID{Name: "new.test"}, Declaration: DraftCreate, MasterFile: "new.db", MasterText: masterApex}
	another := create
	another.Zone.Name = "another.test"
	for _, changes := range [][]DraftChange{
		{edit, remove}, {remove, remove}, {create, another},
		{edit, {Zone: ZoneID{Name: "import.test"}, Declaration: DraftImport, MasterFile: "base.db"}},
	} {
		if draft, err := b.ProposeDraft(t.Context(), changes...); draft != nil || !errors.Is(err, ErrDraftConflict) {
			t.Fatalf("wanted a conflict, got %v, %v", draft, err)
		}
	}
	edit.RRsets = []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.2")}
	if draft, err := b.ProposeDraft(t.Context(), edit); err != nil || len(draft.CandidateFiles()) != 0 || len(draft.Preview().Zones) != 0 {
		t.Fatalf("unchanged RRset produced a candidate: %v, %v", draft, err)
	}
	assertFileText(t, base, masterApex+"www A 192.0.2.2\n")
}

func TestDraftDiffLineRanges(t *testing.T) {
	tests := []struct {
		name string
		base string
		edit []masterReplacement
		want string
	}{
		{"separate records", "a A 192.0.2.1\nb A 192.0.2.2\nc A 192.0.2.3\n", []masterReplacement{
			{textSpan{4, 13}, "192.0.2.10"}, {textSpan{32, 41}, "192.0.2.30"},
		}, "@@ -1,1 +1,1 @@\n-a A 192.0.2.1\n+a A 192.0.2.10\n@@ -3,1 +3,1 @@\n-c A 192.0.2.3\n+c A 192.0.2.30\n"},
		{"append without final newline", "a A 192.0.2.1", []masterReplacement{
			{textSpan{13, 13}, "\nb A 192.0.2.2\n"},
		}, "@@ -1,1 +1,2 @@\n-a A 192.0.2.1\n\\ No newline at end of file\n+a A 192.0.2.1\n+b A 192.0.2.2\n"},
		{"insert and remove adjacent lines", "a A 192.0.2.1\nb A 192.0.2.2\n", []masterReplacement{
			{textSpan{0, 0}, "d A 192.0.2.4\n"}, {textSpan{0, 14}, ""},
		}, "@@ -1,1 +1,1 @@\n-a A 192.0.2.1\n+d A 192.0.2.4\n"},
		{"new file", "", []masterReplacement{{text: "a A 192.0.2.1\n"}}, "@@ -0,0 +1,1 @@\n+a A 192.0.2.1\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			file := draftFile{before: test.base, after: spliceMasterText(test.base, test.edit), replacements: test.edit}
			if got := file.diff("zone.db", 4096); got.Truncated || got.Text != test.want {
				t.Errorf("got\n%s\nwant\n%s", got.Text, test.want)
			}
		})
	}
}

func TestDraftFindsAnotherZoneUsingAnEditedInclude(t *testing.T) {
	cfg := writableConfig(t)
	cfg.Tools.RNDC = filepath.Join(cfg.WorkDir, "unavailable-rndc")
	writeFile(t, cfg.MainConfig, `view "inside" { zone "example.test" { type primary; file "inside.db"; }; };
view "outside" { zone "example.test" { type primary; file "outside.db"; }; };
`)
	const inside = masterApex + `$INCLUDE "shared.db"` + "\n"
	const outside = masterApex + `$INCLUDE "outer.db"` + "\n"
	const outer = `$INCLUDE "shared.db"` + "\n"
	const shared = "common A 192.0.2.3\n"
	for name, text := range map[string]string{
		"inside.db": inside, "outside.db": outside, "outer.db": outer, "shared.db": shared,
	} {
		writeFile(t, filepath.Join(cfg.WorkDir, name), text)
	}
	b := openInstance(t, cfg)
	id := ZoneID{View: "inside", Class: "IN", Name: "example.test."}
	change := DraftChange{Zone: id, RRsets: []RRsetChange{changeRRset("common", dns.TypeA, 300, "192.0.2.4")}}
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	preview := draft.Preview()
	other := ZoneID{View: "outside", Class: "IN", Name: "example.test."}
	if preview.Reconfigure || !slices.Equal(preview.Reload, []ZoneID{id, other}) || len(preview.Files) != 3 ||
		!strings.Contains(preview.Files[2].Text, "+common A 192.0.2.4") {
		t.Fatalf("shared include preview = %+v", preview)
	}
	assertProposedSerial(t, preview, id, 2)
	assertProposedSerial(t, preview, other, 2)
	if len(draft.BaseRevisions()) != 5 {
		t.Fatal("draft did not capture the other zone's source and include revisions")
	}

	t.Run("expansion limit", func(t *testing.T) {
		writeFile(t, filepath.Join(cfg.WorkDir, "outside.db"), masterApex+
			"$GENERATE 1-250001 generated-$ A 192.0.2.1\n"+`$INCLUDE "outer.db"`+"\n")
		draft, err := b.ProposeDraft(t.Context(), change)
		if draft != nil || !errors.Is(err, ErrMasterLimit) {
			t.Fatalf("draft accepted an incomplete dependency scan: draft=%t, err=%v", draft != nil, err)
		}
	})
}
