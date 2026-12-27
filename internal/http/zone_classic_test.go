package http

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func TestSharedZoneChecksBothGrantsAndLinksToEditors(t *testing.T) {
	fixture := openBindTestFixture(t)
	source := bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	alias := bind.ZoneID{View: "shared", Class: "IN", Name: source.Name}
	sourceLink := strings.ReplaceAll(zoneDetailPath(source, "primary"), "&", "&amp;")
	grants, err := access.ParseGrants(`{
		"reader-id": [{"kind":"zones","id":"shared/IN/example.test."},{"kind":"zones","id":"internal/IN/example.test."}],
		"other-reader-id": [{"kind":"zones","id":"internal/IN/example.test."}]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance, ReadGrants: grants}, sampleSessions, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	detail := zoneDetailPath(alias, "in-view")
	assertBindResponse(t, bindTestGET(h, detail, readerToken, false), http.StatusOK,
		[]string{sourceLink, "1301"}, []string{"internal-zones.conf", layouts.ClassicZoneEditPath})
	assertBindResponse(t, bindTestGET(h, detail, "other-reader", false), http.StatusForbidden, nil, []string{sourceLink, "1301"})
	assertBindResponse(t, bindTestGET(bindTestHandler(t, fixture), detail, "other-reader", true), http.StatusOK,
		[]string{"Access to the source view"}, []string{sourceLink, "1301", "internal-zones.conf"})
	for _, editor := range []string{layouts.ZoneRecordsPath, layouts.ZoneSourcePath} {
		path := zonePath(editor, alias, "in-view")
		link := strings.ReplaceAll(zonePath(editor, source, "primary"), "&", "&amp;")
		assertBindResponse(t, bindTestGET(h, path, adminToken, false), http.StatusOK,
			[]string{link, "Zone data comes from view"}, []string{"name=\"master-source\"", "name=\"rrset-row\""})
		assertBindResponse(t, bindTestGET(h, path, readerToken, false), http.StatusForbidden, nil, []string{link})
	}
}

func TestClassicZoneFormAndControlRejectUnapprovedRequests(t *testing.T) {
	fixture := openBindTestFixture(t)
	h := bindTestHandler(t, fixture)
	path := classicCreatePath("forward")
	editor := bindTestGET(h, path, adminToken, false)
	assertBindResponse(t, editor, http.StatusOK, []string{"name=\"forwarders\"", "Create another zone type"}, nil)
	assertBindResponse(t, bindTestGET(h, path, readerToken, false), http.StatusForbidden, nil, []string{"name=\"forwarders\""})
	post := func(route, session string, form url.Values) int {
		t.Helper()
		req := formRequest(route, form)
		addFixtureSession(req, session)
		return send(h, req).Code
	}
	form := url.Values{
		"editor": {"create-classic"}, "type": {"forward"}, "name": {"new.example."}, "view-class": {"internal/IN"},
		"forwarders": {"192.0.2.1"}, csrfField: {documentCSRF(t, bindTestGET(h, "/zones", readerToken, false))},
	}
	if status := post(layouts.DraftPreviewPath, readerToken, form); status != http.StatusForbidden {
		t.Errorf("reader drafted a classic zone: %d", status)
	}
	form.Set(csrfField, documentCSRF(t, editor))
	form.Set("server-addresses", "192.0.2.1")
	if status := post(layouts.DraftPreviewPath, adminToken, form); status != http.StatusBadRequest {
		t.Errorf("invalid forward settings returned %d", status)
	}
	form = url.Values{"name": {"example.test."}, "class": {"IN"}, "view": {"shared"}, "type": {"in-view"}, csrfField: {documentCSRF(t, editor)}}
	if status := post(layouts.ZoneTransferPath+"refresh", adminToken, form); status != http.StatusBadRequest {
		t.Errorf("forwarded control request through an in-view declaration: %d", status)
	}
}
