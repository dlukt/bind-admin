package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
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

func TestZoneDNSSECOperationChecksRoleCSRFAndExactKey(t *testing.T) {
	fixture := openBindTestFixture(t)
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	calls := filepath.Join(fixture.dir, "dnssec-calls")
	rndc := fmt.Sprintf(`#!/bin/sh
case "$*" in
-h)
  printf '%%s\n' 'Usage: rndc test' \
    '  dnssec -checkds [-key id [-alg algorithm]] [-when time] (published|withdrawn) zone [class [view]]' \
    '  dnssec -rollover -key id [-alg algorithm] [-when time] zone [class [view]]' >&2 ;;
'zonestatus example.test. IN internal')
  printf '%%s\n' 'name: example.test.' 'type: primary' 'serial: 40' 'secure: yes' ;;
'dnssec -status example.test. IN internal')
  printf '%%s\n' 'dnssec-policy: fixture' 'current time:  Sun Dec 27 01:33:58 2026' \
    'key: 12000 (ECDSAP256SHA256), KSK' '  published: no' '  key signing: no' \
    '  Key has been removed from the zone' '  - goal: hidden' '  - ds: unretentive' \
    'key: 12001 (ECDSAP256SHA256), KSK' '  published: yes' '  key signing: yes' \
    '  - goal: hidden' '  - ds: omnipresent' \
    'key: 12000 (ED25519), ZSK' '  published: yes' '  zone signing: yes' '  - goal: omnipresent' ;;
'signing -list example.test. IN internal')
  printf '%%s\n' 'No signing records found' ;;
'dnssec -checkds -key 12000 -alg 13 withdrawn example.test. IN internal')
  printf '%%s\n' "$*" >> %q
  printf '%%s\n' 'KSK 12000: Marked DS as withdrawn since 27-Dec-2026 01:33:58.000' ;;
'dnssec -rollover -key 12000 -alg 15 example.test. IN internal')
  printf '%%s\n' 'sensitive-control-diagnostic' ;;
*) exit 2 ;;
esac
`, calls)
	if err := os.WriteFile(fixture.config.Tools.RNDC, []byte(rndc), 0o700); err != nil {
		t.Fatal(err)
	}
	grants, err := access.ParseGrants(fmt.Sprintf(`{%q:[{"kind":"zones","id":%q}]}`, sampleSessions[readerToken].ID, id.GrantID()))
	if err != nil {
		t.Fatal(err)
	}
	var events []journal.Event
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance, ReadGrants: grants}, sampleSessions,
		func(_ context.Context, event journal.Event) { events = append(events, event) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	detail := zoneDetailPath(id, "primary")
	withdrawal := layouts.ZoneDNSSECOperationPath + string(bind.DNSSECDSWithdrawn)
	rollover := layouts.ZoneDNSSECOperationPath + string(bind.DNSSECRollover)
	refresh := layouts.ZoneDNSSECOperationPath + string(bind.DNSSECLoadKeys)
	adminPage := bindTestGET(h, detail, adminToken, false)
	assertBindResponse(t, adminPage, http.StatusOK, []string{withdrawal, rollover}, []string{refresh})
	assertDocumentNonce(t, adminPage)
	readerPage := bindTestGET(h, detail, readerToken, false)
	assertBindResponse(t, readerPage, http.StatusOK, []string{"Active policy"}, []string{withdrawal, rollover})
	adminCSRF, readerCSRF := documentCSRF(t, adminPage), documentCSRF(t, readerPage)
	form := url.Values{
		"name": {id.Name}, "class": {id.Class}, "view": {id.View}, "type": {"primary"},
		"policy": {"fixture"}, "key": {"12000/13"}, "confirm": {"yes"},
	}
	post := func(path, session, csrf string) *httptest.ResponseRecorder {
		form.Set(csrfField, csrf)
		req := formRequest(path, form)
		addFixtureSession(req, session)
		return send(h, req)
	}
	assertBindResponse(t, post(withdrawal, readerToken, readerCSRF), http.StatusForbidden, nil, nil)
	assertBindResponse(t, post(withdrawal, adminToken, ""), http.StatusForbidden, nil, nil)
	form.Del("confirm")
	assertBindResponse(t, post(withdrawal, adminToken, adminCSRF), http.StatusBadRequest, nil, nil)
	form.Set("confirm", "yes")
	form.Set("key", "12000/15")
	assertBindResponse(t, post(withdrawal, adminToken, adminCSRF), http.StatusConflict, []string{"eligible keys have changed"}, nil)
	form.Set("key", "12001/13")
	assertBindResponse(t, post(withdrawal, adminToken, adminCSRF), http.StatusConflict, []string{"eligible keys have changed"}, nil)
	form.Set("key", "12000/13")
	form.Set("policy", "old-policy")
	assertBindResponse(t, post(withdrawal, adminToken, adminCSRF), http.StatusConflict, []string{"eligible keys have changed"}, nil)
	form.Set("policy", "fixture")
	form.Del("key")
	assertBindResponse(t, post(refresh, adminToken, adminCSRF), http.StatusUnprocessableEntity, []string{"tools must advertise"}, nil)
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatalf("a rejected operation invoked RNDC: %v", err)
	}

	form.Set("key", "12000/13")
	if rec := post(withdrawal, adminToken, adminCSRF); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != detail {
		t.Fatalf("DS withdrawal response = %d, %s", rec.Code, rec.Header().Get("Location"))
	}
	logged, err := os.ReadFile(calls)
	if err != nil || string(logged) != "dnssec -checkds -key 12000 -alg 13 withdrawn example.test. IN internal\n" {
		t.Fatalf("unexpected RNDC command: %s (%v)", logged, err)
	}
	form.Set("key", "12000/15")
	uncertain := post(rollover, adminToken, adminCSRF)
	if uncertain.Code != http.StatusSeeOther || uncertain.Header().Get("Location") != detail {
		t.Fatalf("unconfirmed rollover response = %d, %s", uncertain.Code, uncertain.Header().Get("Location"))
	}
	for _, want := range []struct {
		action journal.Action
		result journal.Result
	}{
		{journal.DNSSECDSWithdrawn, journal.Succeeded}, {journal.DNSSECRollover, journal.Unconfirmed},
	} {
		if !slices.ContainsFunc(events, func(event journal.Event) bool {
			return event.Actor == sampleSessions[adminToken].ID && event.Action == want.action && event.Result == want.result &&
				event.Target == (access.Object{Kind: access.Zones, ID: id.GrantID()})
		}) {
			t.Errorf("missing journal event for %s with result %s", want.action, want.result)
		}
	}
}
