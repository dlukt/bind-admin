//go:build bindintegration

package bind

import (
	"path/filepath"
	"strings"
	"testing"
)

func testZoneDeclarationsWithBIND(t *testing.T, checkconf string) {
	cfg := writableConfig(t)
	runtime := makeDir(t, cfg.WorkDir, "runtime")
	cfg.Tools.CheckConf = checkconf
	writeFile(t, cfg.MainConfig, `
options {
	directory "runtime";
	recursion no;
	check-names primary ignore;
	allow-update { any; };
	dnssec-policy default;
	masterfile-format raw;
};
view "public" IN { include "public-zones.conf"; };
`)
	include := filepath.Join(runtime, "public-zones.conf")
	writeFile(t, include, "// Existing comment and no final newline")
	b := openInstance(t, cfg)
	check := func(args ...string) string {
		t.Helper()
		out, err := b.runner.run(t.Context(), cfg.WorkDir, cfg.Tools.CheckConf, args...)
		if err != nil {
			t.Fatalf("named-checkconf %v: %v\n%s\n%s", args, err, out.stdout, out.stderr)
		}
		return out.stdout
	}

	const base = `$TTL 60
@ IN SOA ns.example.test. hostmaster.example.test. 1 60 60 3600 60
@ IN NS ns.example.test.
`
	create, err := b.ProposeZoneCreate(t.Context(), ZoneDeclarationTarget{
		ID: ZoneID{View: "public", Name: `new\034name\092.test`},
	}, `new "zone".db`)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, create.MasterFilePath, base+"@ IN A 192.0.2.10\n")
	writeFile(t, create.File.Path, string(create.File.After))
	if out := check("-z", cfg.MainConfig); !strings.Contains(out, "loaded serial 1") {
		t.Fatalf("new zone did not load: %q", out)
	}

	imported := filepath.Join(runtime, "reverse.db")
	const reverse = base + "1 IN PTR www.example.test.\n"
	writeFile(t, imported, reverse)
	id := ZoneID{View: "public", Name: "10.in-addr.arpa."}
	add, err := b.ProposeZoneImport(t.Context(), ZoneDeclarationTarget{
		ID: id, ConfigPath: include,
	}, "reverse.db")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, add.File.Path, string(add.File.After))
	const reverseZone = "10.in-addr.arpa. IN public primary"
	if out := check("-l", cfg.MainConfig); !strings.Contains(out, reverseZone) {
		t.Fatalf("imported zone is missing from %q", out)
	}
	check("-z", cfg.MainConfig)

	remove, err := b.ProposeZoneRemove(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, remove.File.Path, string(remove.File.After))
	if out := check("-l", cfg.MainConfig); strings.Contains(out, reverseZone) {
		t.Fatalf("removed zone is present in %q", out)
	}
	check("-z", cfg.MainConfig)
	assertFileText(t, imported, reverse)
}
