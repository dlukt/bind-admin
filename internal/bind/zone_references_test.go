package bind

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestEffectiveCatalogAndResponsePolicyReferences(t *testing.T) {
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, `options {
  catalog-zones { include "catalogs.conf"; };
  response-policy { zone "global-policy.test"; } recursive-only no;
};
view "inside" {};
view "outside" {
  catalog-zones { zone "external-catalog.test" in-memory yes; };
  response-policy {};
};
`)
	catalogs := filepath.Join(cfg.WorkDir, "catalogs.conf")
	writeFile(t, catalogs, `zone "CATALOG.test" default-primaries { 192.0.2.53 key "transfer-reference"; } min-update-interval 10;`+"\n")
	b := openInstance(t, cfg)
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	list := inventory.CatalogZones()
	var ids []ZoneID
	for _, ref := range list {
		ids = append(ids, ref.ID)
	}
	want := []ZoneID{{"inside", "IN", "catalog.test."}, {"outside", "IN", "external-catalog.test."}}
	if !slices.Equal(ids, want) || list[0].Source.File != catalogs || list[0].Source.Line != 1 || list[0].Source.Column != 1 ||
		list[1].Source.File != cfg.MainConfig || list[1].Source.Line != 7 {
		t.Fatalf("effective catalogs = %+v", list)
	}
	policies := inventory.ResponsePolicyZones()
	if len(policies) != 1 || policies[0].ID != (ZoneID{"inside", "IN", "global-policy.test."}) ||
		policies[0].Source.File != cfg.MainConfig || policies[0].Source.Line != 3 {
		t.Fatalf("effective RPZs = %+v", policies)
	}
}
