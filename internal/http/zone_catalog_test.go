package http

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

var testCatalogID = bind.ZoneID{View: "internal", Class: "IN", Name: "catalog.test."}

func addCatalogPolicyFixture(t *testing.T, fixture bindTestFixture) {
	t.Helper()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixture.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("catalog.conf", `catalog-zones {
  zone "catalog.test" default-primaries { 192.0.2.53 key "private-catalog-reference"; } in-memory yes;
};
response-policy { zone "filter.test" policy disabled; } qname-wait-recurse no;
zone "catalog.test" {
  type secondary;
  primaries { 192.0.2.53; };
  masterfile-format text;
  file "catalog.db";
};
zone "filter.test" { type primary; file "filter.db"; allow-query { none; }; };
`)
	write("catalog.db", `$TTL 60
@       SOA invalid. invalid. (42 60 60 600 60)
@       NS  invalid.
version TXT "2"
visible.zones PTR visible-member.test.
private.zones PTR private-member.test.
`)
	write("filter.db", `$TTL 60
@  SOA invalid. invalid. (9 60 60 600 60)
@  NS  invalid.
`)
	path := filepath.Join(fixture.dir, "internal-zones.conf")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	write("internal-zones.conf", string(original)+"\ninclude \"catalog.conf\";\n")

	control, err := os.ReadFile(fixture.config.Tools.RNDC)
	if err != nil {
		t.Fatal(err)
	}
	pattern := "case \"$*\" in\n"
	rules := `'zonestatus catalog.test. IN internal')
  printf '%s\n' 'name: catalog.test.' 'type: secondary' 'serial: 42' 'secure: no' ;;
'zonestatus filter.test. IN internal')
  printf '%s\n' 'name: filter.test.' 'type: primary' 'serial: 9' 'secure: no' ;;
'refresh catalog.test. IN internal'|'retransfer catalog.test. IN internal'|reconfig) ;;
`
	replacement := strings.Replace(string(control), pattern, pattern+rules, 1)
	if replacement == string(control) {
		t.Fatal("could not extend the fixture control channel")
	}
	if err := os.WriteFile(fixture.config.Tools.RNDC, []byte(replacement), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogZonePermissionsAndActions(t *testing.T) {
	fixture := openBindTestFixture(t)
	addCatalogPolicyFixture(t, fixture)
	member := bind.ZoneID{View: "internal", Class: "IN", Name: "visible-member.test."}
	encoded, err := json.Marshal(map[string][]access.Object{
		"reader-id": {
			{Kind: access.Zones, ID: testCatalogID.GrantID()},
			{Kind: access.Zones, ID: member.GrantID()},
		},
		"other-reader-id": {{Kind: access.Zones, ID: member.GrantID()}},
	})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := access.ParseGrants(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", ReadGrants: grants, BIND: fixture.instance}, sampleSessions, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}

	selected := catalogZoneURL(testCatalogID)
	refresh := layouts.ZoneTransferPath + "refresh"
	retransfer := layouts.ZoneTransferPath + "retransfer"
	assertBindResponse(t, bindTestGET(handler, layouts.CatalogZonesPath, adminToken, false), 200,
		[]string{"Catalog zones", "catalog.test.", "catalog.conf:2:3"}, []string{"private-catalog-reference"})
	admin := bindTestGET(handler, selected, adminToken, false)
	assertBindResponse(t, admin, 200,
		[]string{"Catalog members", "catalog.conf:2:3", "catalog.db:5:1", "visible.zones.catalog.test.", "private-member.test.", refresh, retransfer},
		[]string{"private-catalog-reference", bindTestSecret})
	assertDocumentNonce(t, admin)
	assertBindResponse(t, bindTestGET(handler, selected+"&q=visible", adminToken, false), 200,
		[]string{"visible-member.test."}, []string{"private-member.test."})
	assertBindResponse(t, bindTestGET(handler, selected, readerToken, false), 200,
		[]string{"visible-member.test.", "visible.zones.catalog.test."},
		[]string{"catalog.conf", "catalog.db", "private-member.test.", "private.zones.catalog.test.", refresh, retransfer})
	assertBindResponse(t, bindTestGET(handler, layouts.CatalogZonesPath, "other-reader", false), 200,
		[]string{"No catalog zones are visible"}, []string{"catalog.test."})
	assertBindResponse(t, bindTestGET(handler, selected, "other-reader", false), 403, nil, []string{"catalog.test.", "visible-member.test."})
	assertBindResponse(t, bindTestGET(handler, selected+"&view=private-public", adminToken, false), 400,
		nil, []string{"catalog.db", "private-member.test."})

	fields := url.Values{
		"csrf": {documentCSRF(t, admin)}, "name": {testCatalogID.Name}, "view": {testCatalogID.View},
		"class": {testCatalogID.Class}, "type": {"secondary"},
	}
	request := formRequest(refresh, fields)
	addFixtureSession(request, readerToken)
	assertBindResponse(t, send(handler, request), 403, nil, []string{"catalog.test."})
	request = formRequest(refresh, fields)
	addFixtureSession(request, adminToken)
	response := send(handler, request)
	assertBindResponse(t, response, 303, nil, nil)
	if got, want := response.Header().Get("Location"), zoneDetailPath(testCatalogID, "secondary"); got != want {
		t.Fatalf("catalog refresh redirected to %q, want %q", got, want)
	}

	policy := bind.ZoneID{View: "internal", Class: "IN", Name: "filter.test."}
	assertBindResponse(t, bindTestGET(handler, zoneDetailPath(policy, "primary"), adminToken, false), 200,
		[]string{"Response policy zone", "Response policy settings", "catalog.conf:4:19"}, []string{"private-catalog-reference"})
}
