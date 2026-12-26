package bind

import (
	"bytes"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dlukt/namedzone"
)

func TestInventoryExpandsIncludesInPlace(t *testing.T) {
	cfg := testConfig(t)
	runtime := makeDir(t, cfg.WorkDir, "runtime")
	groups := makeDir(t, runtime, "groups")
	writeFile(t, cfg.MainConfig, "\n  # main comment\n  include \"bootstrap.conf\";\n  include \"views.conf\";\n")
	writeFile(t, filepath.Join(cfg.WorkDir, "bootstrap.conf"), `
options {
	directory "runtime";
	include "defaults.conf";
};
`)
	defaults := filepath.Join(runtime, "defaults.conf")
	writeFile(t, defaults, `
recursion yes;
notify no;
allow-update { none; };
allow-transfer { none; };
check-names primary fail;
check-names secondary warn;
future-global { unknown; };
allow-query { include; "include"; };
`)
	views := filepath.Join(runtime, "views.conf")
	writeFile(t, views, `
view "Internal" IN {
	include "groups/internal.conf";
	include "common.conf";
};
view Public {
	recursion false;
	allow-transfer { localhost; };
	check-names primary ignore;
	include "groups/public.conf";
	include "common.conf";
};
`)
	internal := filepath.Join(groups, "internal.conf")
	const source = "# Keep this comment.\r\n  zone /* label */ \"\\069XAMPLE.test\" {\r\n" +
		"    future-zone { value \"unknown;{}\"; };\r\n" +
		"    include \"primary-options.conf\";\r\n  };\r\n"
	const sharedSource = `zone "linked.test" {
	type primary;
	file "zones/link.db";
	allow-transfer { none; };
	forward only;
	forwarders { 192.0.2.3; };
};
`
	writeFile(t, internal, source+sharedSource)
	primary := filepath.Join(runtime, "primary-options.conf")
	writeFile(t, primary, `
type /* keep this too */ MASTER;
file "zones/local.db";
allow-transfer {};
`)
	public := filepath.Join(groups, "public.conf")
	writeFile(t, public, `
zone example.test CLASS1 {
	type slave;
	masters { 192.0.2.1; };
	file "zones/public.db";
};
zone linked.test {
	in-view Internal;
	forwarders { 198.51.100.10; };
};
`)
	common := filepath.Join(runtime, "common.conf")
	writeFile(t, common, `zone "common.test" { type primary; file "zones/common.db"; };`)

	inv, err := openInstance(t, cfg).Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if inv.MainConfig != cfg.MainConfig || inv.WorkingDirectory != runtime {
		t.Fatalf("main config %q and working directory %q", inv.MainConfig, inv.WorkingDirectory)
	}
	wantFiles := []string{cfg.MainConfig, filepath.Join(cfg.WorkDir, "bootstrap.conf"), defaults, views, internal, primary, common, public}
	if !slices.Equal(inv.Files, wantFiles) {
		t.Fatalf("files = %v, want %v", inv.Files, wantFiles)
	}
	wantIncludes := []struct {
		target string
		parent int
	}{
		{wantFiles[1], 0}, {defaults, 1}, {views, 0}, {internal, 3}, {primary, 4}, {common, 3}, {public, 3}, {common, 3},
	}
	if len(inv.Includes) != len(wantIncludes) {
		t.Fatalf("include occurrences = %v", inv.Includes)
	}
	for index, want := range wantIncludes {
		got := inv.Includes[index]
		if got.Target != want.target || got.Parent != want.parent {
			t.Errorf("include %d = %+v, want target %q and parent %d", index+1, got, want.target, want.parent)
		}
	}
	first := inv.Includes[0].Source
	if first.File != cfg.MainConfig || first.Line != 3 || first.Column != 3 {
		t.Errorf("first include source = %+v", first)
	}

	if len(inv.Views) != 2 || inv.Views[0].Name != "Internal" || inv.Views[1].Name != "Public" ||
		inv.Views[1].Recursion == nil || *inv.Views[1].Recursion {
		t.Fatalf("views = %+v", inv.Views)
	}
	private := requireZone(t, inv, ZoneID{View: "Internal", Class: "IN", Name: "example.test."})
	secondary := requireZone(t, inv, ZoneID{View: "Public", Class: "IN", Name: "example.test."})
	if private.Type != namedzone.ZonePrimary || secondary.Type != namedzone.ZoneSecondary ||
		len(secondary.Primaries) != 1 || secondary.Primaries[0].Address != "192.0.2.1" {
		t.Errorf("zone types or secondary source = %q, %q, %+v", private.Type, secondary.Type, secondary.Primaries)
	}
	if private.Source.File != internal || private.Source.Line != 2 || private.Source.Column != 3 ||
		private.MasterFile == nil || private.MasterFile.Source.File != primary || private.MasterFile.Source.Line != 3 ||
		private.MasterFile.Path != filepath.Join(runtime, "zones", "local.db") {
		t.Errorf("primary zone sources = %+v and %+v", private.Source, private.MasterFile)
	}
	if secondary.MasterFile == nil || secondary.MasterFile.Path != filepath.Join(runtime, "zones", "public.db") {
		t.Errorf("secondary file source = %+v", secondary.MasterFile)
	}
	shared := requireZone(t, inv, ZoneID{View: "Public", Class: "IN", Name: "linked.test."})
	if shared.Type != ZoneInView || shared.InView == nil || *shared.InView != (ZoneID{View: "Internal", Class: "IN", Name: "linked.test."}) {
		t.Errorf("shared zone = %q, %+v", shared.Type, shared.InView)
	}
	assertOption(t, shared.EffectiveOptions, "allow-transfer", internal, "{ none; }")
	assertOption(t, shared.EffectiveOptions, "file", internal, `"zones/link.db"`)
	assertOption(t, shared.EffectiveOptions, "forwarders", public, "{ 198.51.100.10; }")
	if len(shared.EffectiveOptions["forward"]) != 0 {
		t.Errorf("shared zone inherited the source view's forwarding rule")
	}

	for _, view := range inv.Views {
		requireZone(t, inv, ZoneID{View: view.Name, Class: view.Class, Name: "common.test."})
	}

	assertOption(t, private.EffectiveOptions, "allow-transfer", primary, "{ }")
	assertOption(t, private.EffectiveOptions, "allow-update", defaults, "{ none; }")
	assertOption(t, private.EffectiveOptions, "check-names", defaults, "primary fail")
	assertOption(t, secondary.EffectiveOptions, "allow-transfer", views, "{ localhost; }")
	assertOption(t, secondary.EffectiveOptions, "check-names", defaults, "secondary warn")
	if len(secondary.EffectiveOptions["allow-update"]) != 0 || len(private.EffectiveOptions["recursion"]) != 0 {
		t.Errorf("zone options include settings from the wrong scope or type")
	}
	assertOption(t, private.EffectiveOptions, "future-zone", internal, `{ value "unknown;{}"; }`)
	tree, ok := inv.Syntax(internal)
	want := source + sharedSource
	if !ok || !bytes.Equal(tree.Bytes(), []byte(want)) {
		t.Fatalf("inventory did not preserve the source bytes")
	}
	if got := want[private.Source.Offset:private.Source.End]; got != strings.TrimSpace(strings.TrimPrefix(source, "# Keep this comment.\r\n")) {
		t.Errorf("zone source range = %q", got)
	}
}

func requireZone(t *testing.T, inv *Inventory, id ZoneID) Zone {
	t.Helper()
	match := inv.FindZones(id)
	if len(match) != 1 {
		t.Fatalf("zone %+v has %d declarations", id, len(match))
	}
	return match[0]
}

func assertOption(t *testing.T, options OptionSet, name, file, arguments string) {
	t.Helper()
	found := options[name]
	if len(found) != 1 || found[0].Source.File != file || found[0].Arguments() != arguments {
		t.Errorf("%s = %+v, want %q at %s", name, found, arguments, file)
	}
}

func TestInventoryDefaultViewAndFinalDirectory(t *testing.T) {
	cfg := testConfig(t)
	finalDir := makeDir(t, cfg.WorkDir, "final")
	writeFile(t, cfg.MainConfig, `
zone "@" { type hint; file "hints"; };
zone "." { type redirect; file "redirect"; };
options { directory "final"; forward only; forwarders { 192.0.2.2; }; };
zone "empty.example" { type forward; forwarders {}; };
zone "unconfigured.example" { type forward; };
`)
	inv, err := openInstance(t, cfg).Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Views) != 1 || inv.Views[0].Name != DefaultView || inv.Views[0].Class != "IN" || !inv.Views[0].Implicit {
		t.Fatalf("default view = %+v", inv.Views)
	}
	root := inv.FindZones(ZoneID{View: DefaultView, Class: "IN", Name: "."})
	if len(root) != 2 || root[0].Type != namedzone.ZoneHint || root[1].Type != namedzone.ZoneRedirect ||
		root[0].MasterFile.Path != filepath.Join(finalDir, "hints") {
		t.Fatalf("root zone declarations = %+v", root)
	}
	forward := requireZone(t, inv, ZoneID{View: DefaultView, Class: "IN", Name: "empty.example."})
	assertOption(t, forward.EffectiveOptions, "forwarders", cfg.MainConfig, "{ }")
	if len(forward.EffectiveOptions["forward"]) != 0 {
		t.Errorf("empty zone forwarders inherited a global forwarding policy")
	}
	unset := requireZone(t, inv, ZoneID{View: DefaultView, Class: "IN", Name: "unconfigured.example."})
	if len(unset.EffectiveOptions["forwarders"]) != 0 {
		t.Errorf("forward zone without forwarders inherited the global list")
	}
}

func TestInventoryZoneIdentity(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, `
view "Site" CHAOS {
	zone "Example\.test" { type primary; file "chaos"; };
};
view "Site" IN {
	zone "Example\046test." CLASS1 { type primary; file "internet"; };
};
`)
	inv, err := openInstance(t, cfg).Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, class := range []string{"CLASS3", "IN"} {
		id, err := NewZoneID("Site", class, `EXAMPLE\.TEST`)
		if err != nil {
			t.Fatal(err)
		}
		zone := requireZone(t, inv, id)
		if id.Name != `example\.test.` || zone.Class != id.Class {
			t.Errorf("zone identity = %+v, declaration class = %q", id, zone.Class)
		}
	}
	for _, invalid := range []string{"", "..", `bad\256.test`, `bad\6.test`, "bad\\"} {
		if _, err := NewZoneID("", "", invalid); !errors.Is(err, errConfigSyntax) {
			t.Errorf("invalid zone name %q: %v", invalid, err)
		}
	}
}

func TestInventoryInlineComments(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, `
options {
	recursion yes// }
	;
	directory "." /* } */;
};
zone "example.test" {
	type// }
	primary;
	file "db";
};
`)
	instance := openInstance(t, cfg)
	if _, err := instance.WorkingDirectory(t.Context()); err != nil {
		t.Fatal(err)
	}
	inv, err := instance.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	zone := requireZone(t, inv, ZoneID{View: DefaultView, Class: "IN", Name: "example.test."})
	if zone.Type != namedzone.ZonePrimary {
		t.Errorf("zone type = %q", zone.Type)
	}
}

func TestInventoryDiagnostics(t *testing.T) {
	cases := []struct {
		name      string
		content   string
		line      int
		column    int
		directive string
		want      error
	}{
		{"missing include", " # comment\n   include \"missing.conf\";", 2, 4, "include", fs.ErrNotExist},
		{"cycle", "   include \"cycle.conf\";", 1, 4, "include", errIncludeCycle},
		{"read grant", "   include \"escape.conf\";", 1, 4, "include", ErrOutsideRoots},
		{"missing terminator", "# comment\n   future yes", 2, 4, "", errConfigSyntax},
		{"missing block close", "# comment\n   options { future yes;", 2, 12, "", errConfigSyntax},
		{"unclosed string", "# comment\n   include \"file;", 2, 12, "", errConfigSyntax},
		{"unclosed comment", "   /* comment", 1, 4, "", errConfigSyntax},
		{"stray closing brace", "   };", 1, 4, "", errConfigSyntax},
		{"invalid file", "zone test {\n    type primary;\n    file sensitive-value;\n};", 3, 5, "file", errConfigSyntax},
		{"duplicate zone", "zone Example.test { type primary; };\n   zone \"\\069xample.test.\" { type secondary; };", 2, 4, "zone", errConfigSyntax},
		{"missing in-view source", "view Test {\n    zone example.test { in-view Earlier; };\n};", 2, 25, "in-view", errConfigSyntax},
		{"class mismatch", "view Test CH {\n    zone example.test IN { type primary; };\n};", 2, 5, "zone", errConfigSyntax},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			fragment := filepath.Join(cfg.WorkDir, "fragment.conf")
			writeFile(t, cfg.MainConfig, "include \"fragment.conf\";")
			writeFile(t, fragment, tc.content)
			link(t, cfg.MainConfig, filepath.Join(cfg.WorkDir, "cycle.conf"))
			outside := filepath.Join(cfg.StateDir, "secret.conf")
			writeFile(t, outside, "sensitive-value")
			link(t, outside, filepath.Join(cfg.WorkDir, "escape.conf"))
			inv, err := openInstance(t, cfg).Inventory(t.Context())
			var diagnostic *ConfigError
			if inv != nil || !errors.Is(err, tc.want) || !errors.As(err, &diagnostic) {
				t.Fatalf("inventory diagnostic = %v, want positioned %v", err, tc.want)
			}
			pos := diagnostic.Source
			if pos.File != fragment || pos.Line != tc.line || pos.Column != tc.column || diagnostic.Directive != tc.directive {
				t.Errorf("diagnostic = %+v, want %s:%d:%d %s", diagnostic, fragment, tc.line, tc.column, tc.directive)
			}
			if strings.Contains(err.Error(), "sensitive-value") {
				t.Errorf("diagnostic exposes configuration contents: %v", err)
			}
		})
	}
}
