package bind

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInventorySplitIncludes(t *testing.T) {
	testInventorySplitIncludes(t, "")
}

func testInventorySplitIncludes(t *testing.T, checkconf string) {
	cases := []struct {
		name, main, fragment, recursionFile, recursionText string
	}{
		{
			"ordinary include", "options { include \"fragment.conf\"; };",
			"# one option\r\n  recursion no;", "fragment.conf", "recursion no;",
		},
		{
			"opens block", "include \"fragment.conf\";\n\trecursion no; };",
			"options { // end of include", "named.conf", "recursion no;",
		},
		{
			"closes block", "options { include \"fragment.conf\";",
			"# closes the caller's block\n  recursion no; };", "fragment.conf", "recursion no;",
		},
		{
			"splits option", "options { include \"fragment.conf\";\nno; };",
			"  recursion // end of include", "fragment.conf", "recursion",
		},
		{
			"splits include", "include \"fragment.conf\"; \"recursion.conf\"; };",
			"  options { include", "recursion.conf", "recursion no;",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			files := map[string]string{
				"named.conf": tc.main, "fragment.conf": tc.fragment, "recursion.conf": "recursion no;",
			}
			for name, content := range files {
				writeFile(t, filepath.Join(cfg.WorkDir, name), content)
			}
			instance := openInstance(t, cfg)
			checkSplitConfig(t, instance, checkconf)
			inv, err := instance.Inventory(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			assertOption(t, inv.GlobalOptions, "recursion", filepath.Join(cfg.WorkDir, tc.recursionFile), "no")
			options := inv.GlobalOptions["recursion"]
			if len(options) == 1 {
				assertSourceRange(t, options[0].Source, files[tc.recursionFile], tc.recursionText, tc.name == "splits option")
			}
			if tc.name == "splits include" {
				if len(inv.Includes) != 2 || inv.Includes[1].Parent != 1 ||
					inv.Includes[1].Source.File != filepath.Join(cfg.WorkDir, "fragment.conf") ||
					inv.Includes[1].Target != filepath.Join(cfg.WorkDir, "recursion.conf") {
					t.Fatalf("split include occurrences = %+v", inv.Includes)
				}
				assertSourceRange(t, inv.Includes[1].Source, tc.fragment, "include", true)
			}
			for _, path := range inv.Files {
				tree, ok := inv.Syntax(path)
				if !ok || string(tree.Bytes()) != files[filepath.Base(path)] {
					t.Errorf("inventory did not preserve the bytes of %s", path)
				}
			}
		})
	}
}

func TestInventoryNestedSplitIncludes(t *testing.T) {
	testInventoryNestedSplitIncludes(t, "")
}

func testInventoryNestedSplitIncludes(t *testing.T, checkconf string) {
	cfg := testConfig(t)
	runtime := makeDir(t, cfg.WorkDir, "runtime")
	options := filepath.Join(cfg.WorkDir, "options.conf")
	closer := filepath.Join(runtime, "close-options.conf")
	transfer := filepath.Join(runtime, "transfer.conf")
	views := filepath.Join(runtime, "views.conf")
	zoneStart := filepath.Join(runtime, "zone-start.conf")
	viewClose := filepath.Join(runtime, "close-view.conf")
	const mainText = `# include paths change in the middle of a split block.
include "options.conf";
  directory "runtime";
  include "close-options.conf";
include "views.conf";
`
	const viewText = "  view \"Site\" IN {\r\n" +
		"    include \"zone-start.conf\";\r\n" +
		"    file \"example.db\";\r\n" +
		"    };\r\n" +
		"    include \"close-view.conf\";\r\n" +
		"  ;"
	const zoneText = "# maintain original offsets\r\n  zone \"example.test\" {\r\n    type primary;\r\n"
	writeFile(t, cfg.MainConfig, mainText)
	writeFile(t, options, "options { recursion no;")
	writeFile(t, closer, "include \"transfer.conf\"; };")
	writeFile(t, transfer, "allow-transfer { none; };")
	writeFile(t, views, viewText)
	writeFile(t, zoneStart, zoneText)
	writeFile(t, viewClose, "recursion no; }")

	instance := openInstance(t, cfg)
	checkSplitConfig(t, instance, checkconf)
	inv, err := instance.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if inv.WorkingDirectory != runtime {
		t.Errorf("working directory = %q, want %q", inv.WorkingDirectory, runtime)
	}
	wantFiles := []string{cfg.MainConfig, options, closer, transfer, views, zoneStart, viewClose}
	if !slices.Equal(inv.Files, wantFiles) {
		t.Fatalf("files = %v, want %v", inv.Files, wantFiles)
	}
	wantParents := []int{0, 0, 2, 0, 4, 4}
	if len(inv.Includes) != len(wantParents) {
		t.Fatalf("include occurrences = %+v", inv.Includes)
	}
	for i, parent := range wantParents {
		if got := inv.Includes[i]; got.Parent != parent || got.Target != inv.Files[i+1] {
			t.Errorf("include %d = %+v, want parent %d and target %q", i+1, got, parent, inv.Files[i+1])
		}
	}
	assertSourceRange(t, inv.Includes[4].Source, viewText, `include "zone-start.conf";`, false)

	if len(inv.Views) != 1 || inv.Views[0].Name != "Site" || inv.Views[0].Source.File != views {
		t.Fatalf("views = %+v", inv.Views)
	}
	assertSourceRange(t, inv.Views[0].Source, viewText, "view", true)
	zone := requireZone(t, inv, ZoneID{View: "Site", Class: "IN", Name: "example.test."})
	if zone.Source.File != zoneStart || zone.MasterFile == nil || zone.MasterFile.Source.File != views ||
		zone.MasterFile.Path != filepath.Join(runtime, "example.db") {
		t.Fatalf("zone source = %+v and masterfile = %+v", zone.Source, zone.MasterFile)
	}
	assertSourceRange(t, zone.Source, zoneText, "zone \"example.test\"", true)
	assertSourceRange(t, zone.MasterFile.Source, viewText, `file "example.db";`, false)
	assertOption(t, zone.EffectiveOptions, "allow-transfer", transfer, "{ none; }")
	assertOption(t, inv.Views[0].EffectiveOptions, "recursion", viewClose, "no")
}

func TestInventorySplitIncludeDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name, main, fragment, at, message string
	}{
		{"unclosed block", `include "fragment.conf";`, "# start\noptions { recursion no;", "{", "unclosed block"},
		{"missing semicolon", `options { include "fragment.conf"; };`, "# no semicolon\n  recursion no", "recursion", "statement is missing a semicolon"},
		{"stray closing brace", `options { include "fragment.conf";`, "recursion no; };\n  } # surplus", "} # surplus", "unexpected closing brace"},
		{"unclosed comment", `include "fragment.conf"; */ recursion no; };`, "options {\n  /* comment", "/*", "unclosed comment"},
		{"unclosed quote", `include "fragment.conf"; ."; };`, "options {\n  directory \"", "\"", "unclosed quoted string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			fragment := filepath.Join(cfg.WorkDir, "fragment.conf")
			writeFile(t, cfg.MainConfig, tc.main)
			writeFile(t, fragment, tc.fragment)
			_, err := openInstance(t, cfg).Inventory(t.Context())
			var diagnostic *ConfigError
			if !errors.Is(err, errConfigSyntax) || !errors.As(err, &diagnostic) ||
				diagnostic.Source.File != fragment || !strings.Contains(err.Error(), tc.message) {
				t.Fatalf("diagnostic = %v, want %q in %s", err, tc.message, fragment)
			}
			assertSourceRange(t, diagnostic.Source, tc.fragment, tc.at, true)
		})
	}
}

func checkSplitConfig(t *testing.T, instance *Instance, checkconf string) {
	t.Helper()
	if checkconf == "" {
		return
	}
	out, err := instance.runner.run(t.Context(), instance.cfg.WorkDir, checkconf, instance.cfg.MainConfig)
	if err != nil {
		t.Fatalf("named-checkconf: %v\n%s\n%s", err, out.stdout, out.stderr)
	}
}

func assertSourceRange(t *testing.T, got Source, original, match string, point bool) {
	t.Helper()
	offset := strings.Index(original, match)
	if offset < 0 {
		t.Fatalf("missing source marker %q", match)
	}
	line := strings.Count(original[:offset], "\n") + 1
	column := offset - strings.LastIndexByte(original[:offset], '\n')
	end := offset + len(match)
	if point {
		end = offset
	}
	if got.Offset != offset || got.End != end || got.Line != line || got.Column != column {
		t.Errorf("source = %+v, want offsets %d:%d at %d:%d", got, offset, end, line, column)
	}
}
