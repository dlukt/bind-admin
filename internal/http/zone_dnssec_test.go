package http

import (
	"testing"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func TestZoneDSExportAccessAndPrerequisites(t *testing.T) {
	h := bindTestHandler(t, openBindTestFixture(t))
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	primary := zonePath(layouts.ZoneDSExportPath, id, "primary")
	assertBindResponse(t, bindTestGET(h, primary, "", false), 303, nil, nil)
	assertBindResponse(t, bindTestGET(h, primary, readerToken, false), 422, []string{"requires a signed zone"}, nil)

	id.View = "shared"
	shared := zonePath(layouts.ZoneDSExportPath, id, "in-view")
	assertBindResponse(t, bindTestGET(h, shared, "other-reader", false), 403, []string{"source view"}, nil)

	id.View = "private-public"
	private := zonePath(layouts.ZoneDSExportPath, id, "primary")
	assertBindResponse(t, bindTestGET(h, private, readerToken, false), 403, nil, []string{"BIND_DNS_TARGETS"})
	assertBindResponse(t, bindTestGET(h, private, adminToken, false), 422, []string{"BIND_DNS_TARGETS"}, nil)
}
