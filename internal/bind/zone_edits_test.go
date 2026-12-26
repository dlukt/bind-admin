package bind

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProposeZoneCreatePreservesViewBytes(t *testing.T) {
	cfg := writableConfig(t)
	runtime := makeDir(t, cfg.WorkDir, "runtime")
	views := filepath.Join(runtime, "views.conf")
	const main = "# original include\noptions { directory \"runtime\"; };\ninclude \"views.conf\";\n"
	const document = "# keep Grüße and every CRLF\r\n" +
		"view \"Site\" CHAOS {\r\n" +
		"  future-view { value \"}; // this is a string\"; };\r\n" +
		"  include \"view-options.conf\"; // keep the include at this offset\r\n" +
		"  # keep the trailing comment in the view\r\n" +
		"  } /* before semicolon */ ;\r\n" +
		"view \"Site\" IN { zone \"0.192.in-addr.arpa\" { type primary; file \"internet.db\"; }; };\r\n" +
		"# keep EOF trivia"
	const viewOptions = "allow-update { any; };\r\ndnssec-policy default;\r\n"
	writeFile(t, cfg.MainConfig, main)
	writeFile(t, views, document)
	writeFile(t, filepath.Join(runtime, "view-options.conf"), viewOptions)
	b := openInstance(t, cfg)

	target := ZoneDeclarationTarget{ID: ZoneID{View: "Site", Class: "class3", Name: "0.192.IN-ADDR.ARPA"}}
	proposal, err := b.ProposeZoneCreate(t.Context(), target, "reverse.db")
	if err != nil {
		t.Fatal(err)
	}
	wantID := ZoneID{View: "Site", Class: "CH", Name: "0.192.in-addr.arpa."}
	master := filepath.Join(cfg.ManagedZonesDir, "reverse.db")
	if proposal.ID != wantID || proposal.MasterFilePath != master || proposal.MasterFileExists {
		t.Fatalf("proposal resolves to %+v, masterfile %q, exists %v", proposal.ID, proposal.MasterFilePath, proposal.MasterFileExists)
	}
	insert := "  \tzone \"0.192.in-addr.arpa.\" CH {\r\n" +
		"  \t\ttype primary;\r\n" +
		"  \t\tfile \"" + master + "\";\r\n" +
		"  \t\tallow-update { none; };\r\n" +
		"  \t\tdnssec-policy none;\r\n" +
		"  \t\tmasterfile-format text;\r\n" +
		"  \t};\r\n"
	offset := strings.Index(document, "  } /* before")
	assertConfigEdit(t, proposal.File, views, document, offset, offset, insert)
	assertFileText(t, cfg.MainConfig, main)
	assertFileText(t, filepath.Join(runtime, "view-options.conf"), viewOptions)
	if _, err := os.Stat(master); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("create proposal touched masterfile: %v", err)
	}

	writeFile(t, views, string(proposal.File.After))
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	created := requireZone(t, inv, wantID)
	if !created.IsStaticPrimary() || created.MasterFile.Path != master {
		t.Fatalf("created zone has type %q and masterfile %+v", created.Type, created.MasterFile)
	}
	requireZone(t, inv, ZoneID{View: "Site", Class: "IN", Name: wantID.Name})
}

func TestProposeZoneImportResolvesNestedViewInclude(t *testing.T) {
	cfg := writableConfig(t)
	runtime := makeDir(t, cfg.WorkDir, "runtime")
	writeFile(t, cfg.MainConfig, `options { directory "runtime"; };
view "Public" { include "outer.conf"; };
`)
	writeFile(t, filepath.Join(runtime, "outer.conf"), `include "nested.conf";`)
	const original = "// Source ends in a comment without a newline"
	nested := filepath.Join(runtime, "nested.conf")
	writeFile(t, nested, original)
	store := makeDir(t, runtime, "data")
	linked := makeDir(t, store, "dir")
	link(t, linked, filepath.Join(runtime, "alias"))
	master := filepath.Join(store, `import "name".db`)
	writeFile(t, master, "masterfile data")
	b := openInstance(t, cfg)

	id := ZoneID{View: "Public", Name: `Example\034\092.TEST`}
	proposal, err := b.ProposeZoneImport(t.Context(), ZoneDeclarationTarget{ID: id, ConfigPath: nested}, `alias/../import "name".db`)
	if err != nil {
		t.Fatal(err)
	}
	wantID := ZoneID{View: id.View, Class: "IN", Name: `example\"\\.test.`}
	if proposal.ID != wantID || proposal.MasterFilePath != master || !proposal.MasterFileExists {
		t.Fatalf("proposal resolves to %+v, masterfile %q, exists %v", proposal.ID, proposal.MasterFilePath, proposal.MasterFileExists)
	}
	insert := "\nzone \"example\\034\\092.test.\" IN {\n" +
		"\ttype primary;\n\tfile \"" + strings.ReplaceAll(master, `"`, `\"`) + "\";\n" +
		"\tallow-update { none; };\n\tdnssec-policy none;\n\tmasterfile-format text;\n};\n"
	assertConfigEdit(t, proposal.File, nested, original, len(original), len(original), insert)
	assertFileText(t, master, "masterfile data")

	writeFile(t, nested, string(proposal.File.After))
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if zone := requireZone(t, inv, wantID); zone.MasterFile.Path != master {
		t.Fatalf("reparsed masterfile = %+v", zone.MasterFile)
	}
}

func TestProposeZoneRemovePreservesOtherDeclarations(t *testing.T) {
	cfg := writableConfig(t)
	const main = `zone "." { type hint; file "root.hints"; };
include "zones.conf";
zone "." { type redirect; file "redirect.db"; };
`
	writeFile(t, cfg.MainConfig, main)
	path := filepath.Join(cfg.WorkDir, "zones.conf")
	const prefix = " \t# preceding annotation\r\n\t/* another comment */ \t"
	const statement = "zone /* root zone */ \".\" {\r\n" +
		"\tinclude \"root-options.conf\";\r\n" +
		"\tfuture-zone { sentinel; };\r\n" +
		"} /* semicolon gap */ ;"
	const suffix = " // trailing annotation\r\nzone \"other.test\" { type primary; file \"other.db\"; };\r\n"
	writeFile(t, path, prefix+statement+suffix)
	const child = "type MASTER;\nfile \"stale.db\";\nallow-update { /* keep */ ! ANY; NONE; };\n"
	writeFile(t, filepath.Join(cfg.WorkDir, "root-options.conf"), child)

	b := openInstance(t, cfg)
	proposal, err := b.ProposeZoneRemove(t.Context(), ZoneID{Name: "@"})
	if err != nil {
		t.Fatal(err)
	}
	assertConfigEdit(t, proposal.File, path, prefix+statement+suffix, len(prefix), len(prefix)+len(statement), "")
	if proposal.ID != (ZoneID{View: DefaultView, Class: "IN", Name: "."}) ||
		proposal.MasterFilePath != filepath.Join(cfg.WorkDir, "stale.db") || proposal.MasterFileExists {
		t.Fatalf("proposal resolves to %+v, masterfile %q, exists %v", proposal.ID, proposal.MasterFilePath, proposal.MasterFileExists)
	}
	assertFileText(t, cfg.MainConfig, main)
	assertFileText(t, filepath.Join(cfg.WorkDir, "root-options.conf"), child)
	writeFile(t, path, string(proposal.File.After))
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	matches := inv.FindZones(proposal.ID)
	if len(matches) != 2 || matches[0].Type != "hint" || matches[1].Type != "redirect" {
		t.Fatalf("remaining root declarations = %+v", matches)
	}
}

func TestProposeZoneRejectsOtherAndSharedScopes(t *testing.T) {
	cfg := writableConfig(t)
	const main = `options { include "options.conf"; };
view "A" { include "shared.conf"; zone "existing.test" { type primary; file "a.db"; }; };
view "B" { include "shared.conf"; include "view-b.conf"; };
`
	writeFile(t, cfg.MainConfig, main)
	writeFile(t, filepath.Join(cfg.WorkDir, "options.conf"), "recursion no;")
	writeFile(t, filepath.Join(cfg.WorkDir, "shared.conf"), `zone "shared.test" { type primary; file "shared.db"; };`)
	writeFile(t, filepath.Join(cfg.WorkDir, "view-b.conf"), "")
	writeFile(t, filepath.Join(cfg.WorkDir, "unused.conf"), "")
	b := openInstance(t, cfg)

	for _, name := range []string{"options.conf", "shared.conf", "view-b.conf", "unused.conf"} {
		t.Run(name, func(t *testing.T) {
			target := ZoneDeclarationTarget{
				ID: ZoneID{View: "A", Name: "new.test"}, ConfigPath: filepath.Join(cfg.WorkDir, name),
			}
			if _, err := b.ProposeZoneCreate(t.Context(), target, "new.db"); !errors.Is(err, ErrZoneEditTarget) {
				t.Fatalf("error = %v, want invalid edit target", err)
			}
		})
	}
	for _, tc := range []struct {
		id   ZoneID
		want error
	}{
		{ZoneID{View: "A", Name: "EXISTING.TEST."}, ErrZoneExists},
		{ZoneID{View: "A", Class: "CH", Name: "new.test"}, ErrZoneEditTarget},
		{ZoneID{View: "a", Name: "new.test"}, ErrZoneEditTarget},
		{ZoneID{Name: "new.test"}, ErrZoneEditTarget},
	} {
		if _, err := b.ProposeZoneCreate(t.Context(), ZoneDeclarationTarget{ID: tc.id}, "new.db"); !errors.Is(err, tc.want) {
			t.Errorf("creation of %+v: %v, want %v", tc.id, err, tc.want)
		}
	}
	if _, err := b.ProposeZoneRemove(t.Context(), ZoneID{View: "A", Name: "shared.test"}); !errors.Is(err, ErrZoneEditTarget) {
		t.Fatalf("shared file removal: %v, want invalid edit target", err)
	}
	assertFileText(t, cfg.MainConfig, main)
}

func TestProposeZoneRejectsAnIncludeInsideImplicitZone(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, `zone "one.test" { type primary; file "one.db"; include "zone-options.conf"; };`)
	child := filepath.Join(cfg.WorkDir, "zone-options.conf")
	writeFile(t, child, "notify no;")
	target := ZoneDeclarationTarget{ID: ZoneID{Name: "new.test"}, ConfigPath: child}
	b := openInstance(t, cfg)
	if _, err := b.ProposeZoneCreate(t.Context(), target, "new.db"); !errors.Is(err, ErrZoneEditTarget) {
		t.Fatalf("nested zone include: %v, want invalid edit target", err)
	}
}

func TestProposeZoneEditsInSplitView(t *testing.T) {
	cfg := writableConfig(t)
	const main = `view "Public" {
  zone "split.test" { include "split-zone.conf"; ;
  include "view-body.conf";
  include "close-view.conf";
`
	const splitZone = `type primary; file "split.db"; }`
	const viewBody = `zone "whole.test" { type primary; file "whole.db"; };`
	const closeView = "# closing fragment\n  };\n"
	splitPath := filepath.Join(cfg.WorkDir, "split-zone.conf")
	bodyPath := filepath.Join(cfg.WorkDir, "view-body.conf")
	closePath := filepath.Join(cfg.WorkDir, "close-view.conf")
	writeFile(t, cfg.MainConfig, main)
	writeFile(t, splitPath, splitZone)
	writeFile(t, bodyPath, viewBody)
	writeFile(t, closePath, closeView)

	b := openInstance(t, cfg)
	splitID := ZoneID{View: "Public", Class: "IN", Name: "split.test."}
	if _, err := b.ProposeZoneRemove(t.Context(), splitID); !errors.Is(err, ErrZoneEditTarget) {
		t.Fatalf("split zone removal = %v, want invalid edit target", err)
	}
	wholeID := ZoneID{View: "Public", Class: "IN", Name: "whole.test."}
	whole, err := b.ProposeZoneRemove(t.Context(), wholeID)
	if err != nil {
		t.Fatal(err)
	}
	assertConfigEdit(t, whole.File, bodyPath, viewBody, 0, len(viewBody), "")

	addedID := ZoneID{View: "Public", Class: "IN", Name: "new.test."}
	for _, path := range []string{"", splitPath} {
		target := ZoneDeclarationTarget{ID: addedID, ConfigPath: path}
		if _, err := b.ProposeZoneCreate(t.Context(), target, "new.db"); !errors.Is(err, ErrZoneEditTarget) {
			t.Errorf("insertion at %q: %v, want invalid edit target", path, err)
		}
	}
	add, err := b.ProposeZoneCreate(t.Context(), ZoneDeclarationTarget{ID: addedID, ConfigPath: closePath}, "new.db")
	if err != nil {
		t.Fatal(err)
	}
	offset := strings.Index(closeView, "  };")
	insert := "  \tzone \"new.test.\" IN {\n" +
		"  \t\ttype primary;\n" +
		"  \t\tfile \"" + filepath.Join(cfg.ManagedZonesDir, "new.db") + "\";\n" +
		"  \t\tallow-update { none; };\n" +
		"  \t\tdnssec-policy none;\n" +
		"  \t\tmasterfile-format text;\n" +
		"  \t};\n"
	assertConfigEdit(t, add.File, closePath, closeView, offset, offset, insert)
	assertFileText(t, cfg.MainConfig, main)
	assertFileText(t, splitPath, splitZone)
	writeFile(t, whole.File.Path, string(whole.File.After))
	writeFile(t, add.File.Path, string(add.File.After))
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	requireZone(t, inv, splitID)
	requireZone(t, inv, addedID)
	if got := inv.FindZones(wholeID); len(got) != 0 {
		t.Errorf("removed zone is still configured: %+v", got)
	}
}

func TestProposeZoneRejectsIncludeEndingInAnotherScope(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, `include "split.conf"; recursion no; };`)
	split := filepath.Join(cfg.WorkDir, "split.conf")
	writeFile(t, split, "options {")
	b := openInstance(t, cfg)
	target := ZoneDeclarationTarget{ID: ZoneID{Name: "new.test"}, ConfigPath: split}
	if _, err := b.ProposeZoneCreate(t.Context(), target, "new.db"); !errors.Is(err, ErrZoneEditTarget) {
		t.Fatalf("insertion in an open options block = %v, want invalid edit target", err)
	}
}

func TestProposeZoneDistinguishesViewIncludeOccurrences(t *testing.T) {
	cfg := writableConfig(t)
	writeFile(t, cfg.MainConfig, `include "view.conf"; "A" { include "a.conf"; };
include "view.conf"; "B" { include "b.conf"; };
`)
	writeFile(t, filepath.Join(cfg.WorkDir, "view.conf"), "view")
	writeFile(t, filepath.Join(cfg.WorkDir, "a.conf"), "")
	pathB := filepath.Join(cfg.WorkDir, "b.conf")
	writeFile(t, pathB, "")
	b := openInstance(t, cfg)
	id := ZoneID{View: "A", Name: "new.test"}
	if _, err := b.ProposeZoneCreate(t.Context(), ZoneDeclarationTarget{ID: id, ConfigPath: pathB}, "new.db"); !errors.Is(err, ErrZoneEditTarget) {
		t.Fatalf("insertion in the other occurrence = %v, want invalid edit target", err)
	}
	id.View = "B"
	if _, err := b.ProposeZoneCreate(t.Context(), ZoneDeclarationTarget{ID: id, ConfigPath: pathB}, "new.db"); err != nil {
		t.Fatalf("insertion in the selected occurrence: %v", err)
	}
}

func TestProposeZoneRemoveRejectsNonStaticOrReferencedZones(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		id           ZoneID
		want         error
	}{
		{"secondary", `zone "example.test" { type secondary; file "zone.db"; primaries { 192.0.2.1; }; };`, ZoneID{}, ErrNotStaticPrimary},
		{"missing declaration", "", ZoneID{}, ErrZoneNotFound},
		{"without file", `zone "example.test" { type primary; };`, ZoneID{}, ErrNotStaticPrimary},
		{"update ACL", `zone "example.test" { type primary; file "zone.db"; allow-update { 192.0.2.1; }; };`, ZoneID{}, ErrNotStaticPrimary},
		{"empty update ACL", `zone "example.test" { type primary; file "zone.db"; allow-update {}; };`, ZoneID{}, ErrNotStaticPrimary},
		{"named update ACL", `acl "no-updates" { none; }; zone "example.test" { type primary; file "zone.db"; allow-update { no-updates; }; };`, ZoneID{}, ErrNotStaticPrimary},
		{"inherited update ACL", `options { allow-update { any; }; }; zone "example.test" { type primary; file "zone.db"; };`, ZoneID{}, ErrNotStaticPrimary},
		{"update policy", `zone "example.test" { type primary; file "zone.db"; update-policy local; };`, ZoneID{}, ErrNotStaticPrimary},
		{"inline signing", `zone "example.test" { type primary; file "zone.db"; inline-signing yes; };`, ZoneID{}, ErrNotStaticPrimary},
		{"inherited DNSSEC policy", `options { dnssec-policy default; }; zone "example.test" { type primary; file "zone.db"; };`, ZoneID{}, ErrNotStaticPrimary},
		{"outside masterfile", `zone "example.test" { type primary; file "../state/zone.db"; };`, ZoneID{}, ErrOutsideRoots},
		{"in-view target", `view "A" { zone "example.test" { type primary; file "zone.db"; }; }; view "B" { zone "example.test" { in-view "A"; }; };`, ZoneID{View: "A"}, ErrZoneReferenced},
		{"in-view alias", `view "A" { zone "example.test" { type primary; file "zone.db"; }; }; view "B" { zone "example.test" { in-view "A"; }; };`, ZoneID{View: "B"}, ErrNotStaticPrimary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := writableConfig(t)
			writeFile(t, cfg.MainConfig, tc.config)
			id := tc.id
			id.Name = "example.test"
			b := openInstance(t, cfg)
			if _, err := b.ProposeZoneRemove(t.Context(), id); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			assertFileText(t, cfg.MainConfig, tc.config)
		})
	}
}

func TestProposeZoneUsesReadAndWriteGrants(t *testing.T) {
	cfg := testConfig(t)
	const main = `include "zones.conf";`
	writeFile(t, cfg.MainConfig, main)
	include := filepath.Join(cfg.ManagedZonesDir, "zones.conf")
	link(t, include, filepath.Join(cfg.WorkDir, "zones.conf"))
	writeFile(t, include, "")
	occupied := filepath.Join(cfg.ManagedZonesDir, "used.db")
	writeFile(t, occupied, "existing data")
	out := filepath.Join(cfg.StateDir, "new.db")
	link(t, out, filepath.Join(cfg.ManagedZonesDir, "escape.db"))
	b := openInstance(t, cfg)

	id := ZoneID{Name: "new.test"}
	if _, err := b.ProposeZoneCreate(t.Context(), ZoneDeclarationTarget{ID: id}, "new.db"); !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("create in read-only source: %v, want write grant failure", err)
	}
	target := ZoneDeclarationTarget{ID: id, ConfigPath: filepath.Join(cfg.WorkDir, "zones.conf")}
	for _, tc := range []struct {
		name string
		want error
	}{
		{occupied, fs.ErrExist},
		{filepath.Join(cfg.WorkDir, "read-only.db"), ErrOutsideRoots},
		{"escape.db", ErrOutsideRoots},
		{out, ErrOutsideRoots},
	} {
		if _, err := b.ProposeZoneCreate(t.Context(), target, tc.name); !errors.Is(err, tc.want) {
			t.Errorf("create %q: %v, want %v", tc.name, err, tc.want)
		}
	}

	proposal, err := b.ProposeZoneCreate(t.Context(), target, "new.db")
	if err != nil {
		t.Fatal(err)
	}
	if proposal.File.Path != include || proposal.MasterFilePath != filepath.Join(cfg.ManagedZonesDir, "new.db") {
		t.Fatalf("create paths = %q and %q", proposal.File.Path, proposal.MasterFilePath)
	}
	assertFileText(t, cfg.MainConfig, main)
	assertFileText(t, include, "")
	assertFileText(t, occupied, "existing data")

	for _, tc := range []struct {
		name string
		want error
	}{
		{out, ErrOutsideRoots},
		{filepath.Join(cfg.ManagedZonesDir, "escape.db"), ErrOutsideRoots},
		{include, errPathType},
		{filepath.Join(cfg.ManagedZonesDir, "missing.db"), fs.ErrNotExist},
	} {
		if _, err := b.ProposeZoneImport(t.Context(), target, tc.name); !errors.Is(err, tc.want) {
			t.Errorf("import %q: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestProposeZoneCreateRejectsMissingMasterFileAlreadyConfigured(t *testing.T) {
	cfg := writableConfig(t)
	link(t, "future.db", filepath.Join(cfg.ManagedZonesDir, "indirect.db"))
	writeFile(t, cfg.MainConfig, `zone "configured.test" { type primary; file "../managed/indirect.db"; };`)
	b := openInstance(t, cfg)
	target := ZoneDeclarationTarget{ID: ZoneID{Name: "new.test"}}
	if _, err := b.ProposeZoneCreate(t.Context(), target, "future.db"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("create with configured masterfile: %v, want path conflict", err)
	}
}

func writableConfig(t *testing.T) Config {
	t.Helper()
	cfg := testConfig(t)
	cfg.WriteRoots = append(cfg.WriteRoots, cfg.WorkDir)
	return cfg
}

func assertConfigEdit(t *testing.T, got ConfigFileEdit, path, before string, start, end int, insert string) {
	t.Helper()
	if got.Path != path || got.Start != start || got.End != end {
		t.Errorf("edit location = %q [%d:%d], want %q [%d:%d]", got.Path, got.Start, got.End, path, start, end)
	}
	after := before[:start] + insert + before[end:]
	if !bytes.Equal(got.Before, []byte(before)) || !bytes.Equal(got.After, []byte(after)) {
		t.Fatalf("edit bytes\nbefore %q\n after %q\n  want %q", got.Before, got.After, after)
	}
	assertFileText(t, path, before)
}

func assertFileText(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		t.Fatalf("file %q = %q, %v, want %q", path, data, err, want)
	}
}
