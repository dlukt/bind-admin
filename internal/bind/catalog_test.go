package bind

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCatalogMembershipFromAllowedFiles(t *testing.T) {
	cfg := testConfig(t)
	main := `options { catalog-zones { zone "catalog.test"; }; };
zone "catalog.test" { type secondary; file "catalog.db"; masterfile-format text; };
`
	writeFile(t, cfg.MainConfig, main)
	writeFile(t, filepath.Join(cfg.WorkDir, "catalog.db"), `$TTL 60
@ SOA invalid. invalid. (42 60 60 600 60)
@ NS invalid.
version TXT "2"
coo.id.zones PTR other-catalog.test.
$INCLUDE "members.db"
`)
	members := filepath.Join(cfg.WorkDir, "members.db")
	writeFile(t, members, "id.zones PTR Member.Test.\n")
	b := openInstance(t, cfg)
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	zone, found := inventory.CatalogDeclaration(ZoneID{DefaultView, "IN", "catalog.test."})
	if !found {
		t.Fatal("catalog secondary was not resolved")
	}
	catalog, err := b.ReadCatalog(t.Context(), inventory.WorkingDirectory, zone)
	if err != nil || catalog.Version != "2" || catalog.Serial != 42 || len(catalog.Members) != 1 {
		t.Fatalf("catalog snapshot: %+v, %v", catalog, err)
	}
	member := catalog.Members[0]
	if member.Name != "member.test." || member.Owner != "id.zones.catalog.test." || member.Source.File != members || member.Source.Line != 1 {
		t.Fatalf("incorrect membership source: %+v", member)
	}

	outside := filepath.Join(t.TempDir(), "catalog-members.db")
	writeFile(t, outside, "private.zones PTR private.test.\n")
	link(t, outside, filepath.Join(cfg.WorkDir, "outside-link"))
	writeFile(t, members, "$INCLUDE \"outside-link\"\n")
	if partial, err := b.ReadCatalog(t.Context(), inventory.WorkingDirectory, zone); !errors.Is(err, ErrOutsideRoots) || len(partial.Members) != 0 {
		t.Fatalf("catalog imported members from an unapproved path: %+v, %v", partial, err)
	}
}
