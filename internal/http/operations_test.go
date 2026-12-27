package http

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func TestOperationsRequireAdministratorAndCSRF(t *testing.T) {
	h := bindTestHandler(t, openBindTestFixture(t))
	reader := bindTestGET(h, layouts.OperationsPath, readerToken, false)
	assertBindResponse(t, reader, http.StatusOK, []string{"BIND service"}, []string{"data-bind-operation", "Check configuration"})
	for _, path := range []string{
		layouts.ConfigurationCheckPath, layouts.ReconfigurePath, layouts.ReloadZonePath,
		layouts.CacheControlPath + "flush", layouts.CacheControlPath + "flushname", layouts.CacheControlPath + "flushtree",
		layouts.DNSDiagnosticPath,
	} {
		t.Run(path, func(t *testing.T) {
			for _, tc := range []struct {
				session string
				status  int
			}{
				{"", http.StatusUnauthorized}, {readerToken, http.StatusForbidden}, {adminToken, http.StatusForbidden},
			} {
				r := formRequest(path, url.Values{})
				addFixtureSession(r, tc.session)
				r.Header.Set(datastar.RequestHeader, "true")
				if rec := send(h, r); rec.Code != tc.status {
					t.Fatalf("session %q got %d, want %d", tc.session, rec.Code, tc.status)
				}
			}
			if rec := bindTestGET(h, path, adminToken, false); rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("GET %s returned %d", path, rec.Code)
			}
		})
	}
}

func TestOperationsResultsAndTargets(t *testing.T) {
	fixture := openBindTestFixture(t)
	calls := filepath.Join(fixture.dir, "operation-calls")
	if err := os.WriteFile(fixture.config.Tools.RNDC, []byte(`#!/bin/sh
set -eu
case "$1" in
-h) printf '%s\n' 'Usage: rndc ...' '  flush [view]' '  flushname name [view]' >&2;;
status) printf '%s\n' 'server is up and running';;
zonestatus) printf '%s\n' 'name: example.test.' 'serial: 1301' 'type: primary' 'secure: no';;
*) printf '%s\n' "$*" >> '`+calls+`'; printf '%s\n' '`+bindTestSecret+`';;
esac
`), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.config.Tools.CheckZone, []byte("#!/bin/sh\nprintf '%s\\n' 'zone example.test/IN: loaded serial 1301'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var events []journal.Event
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance}, sampleSessions,
		func(_ context.Context, event journal.Event) { events = append(events, event) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	get := bindTestGET(h, layouts.OperationsPath, adminToken, false)
	assertBindResponse(t, get, http.StatusOK,
		[]string{"Check configuration", "internal/IN/example.test.", "Flush cached name"},
		[]string{"shared/IN/example.test.", "flushtree", "data-nonce=\"\""})
	csrf := documentCSRF(t, get)
	post := func(path string, values url.Values, enhanced bool) *http.Request {
		values.Set(csrfField, csrf)
		r := formRequest(path, values)
		addFixtureSession(r, adminToken)
		if enhanced {
			r.Header.Set(datastar.RequestHeader, "true")
		}
		return r
	}
	for _, tc := range []struct {
		path    string
		fields  url.Values
		status  int
		visible string
		action  journal.Action
	}{
		{layouts.ConfigurationCheckPath, url.Values{}, http.StatusOK, "named-checkconf -z", journal.CheckConfiguration},
		{layouts.ReconfigurePath, url.Values{"extra": {"public"}}, http.StatusUnprocessableEntity, "Check the target", journal.Reconfigure},
		{layouts.ReloadZonePath, url.Values{"zone": {"bogus/IN/example.test."}}, http.StatusNotFound, "could not be found", journal.ReloadPrimary},
		{layouts.ReloadZonePath, url.Values{"zone": {"internal/IN/example.test.", "private-public/IN/example.test."}}, http.StatusUnprocessableEntity, "Check the target", journal.ReloadPrimary},
		{layouts.CacheControlPath + "flushname", url.Values{"view": {"internal"}, "name": {"."}}, http.StatusUnprocessableEntity, "Check the target", journal.FlushCacheName},
		{layouts.DNSDiagnosticPath, url.Values{"view-class": {"internal/IN"}, "name": {"example.test."}, "type": {"A"}, "server": {"192.0.2.1"}}, http.StatusUnprocessableEntity, "Check the target", journal.QueryDNS},
	} {
		r := post(tc.path, tc.fields, false)
		rec := send(h, r)
		assertBindResponse(t, rec, tc.status, []string{tc.visible}, nil)
		if latest := events[len(events)-1]; latest.Action != tc.action || latest.Actor != "admin-id" {
			t.Errorf("unexpected journal event %+v", latest)
		}
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatalf("invalid operation or configuration check sent a mutation: %v", err)
	}
	r := post(layouts.ReloadZonePath, url.Values{"zone": {"internal/IN/example.test."}}, true)
	rec := send(h, r)
	assertBindResponse(t, rec, http.StatusOK, []string{"id=\"bind-operation-result\"", "1301", "example.test. · internal · IN", "named-checkzone"}, []string{"<!DOCTYPE html>", "<script"})
	if rec.Header().Get("Datastar-Selector") != "#bind-operation-result" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("operation fragment headers = %v", rec.Header())
	}
	latest := events[len(events)-1]
	if latest.Target != (access.Object{Kind: access.Zones, ID: "internal/IN/example.test."}) || latest.Result != journal.Succeeded {
		t.Fatalf("reload event = %+v", latest)
	}
	r = post(layouts.ReconfigurePath, url.Values{}, false)
	assertBindResponse(t, send(h, r), http.StatusOK, []string{"BIND finished reconfiguring."}, nil)
	r = post(layouts.CacheControlPath+"flushname", url.Values{"view": {"private-public"}, "name": {"Example.TEST"}}, false)
	assertBindResponse(t, send(h, r), http.StatusOK, []string{"private-public · example.test.", "BIND completed the cache operation."}, nil)
	r = post(layouts.CacheControlPath+"flushtree", url.Values{"view": {"private-public"}, "name": {"example.test"}}, false)
	assertBindResponse(t, send(h, r), http.StatusServiceUnavailable, []string{"view-scoped cache commands"}, nil)
	actual, err := os.ReadFile(calls)
	const want = "reload example.test. IN internal\nreconfig\nflushname example.test. private-public\n"
	if err != nil || strings.TrimSpace(string(actual)) != strings.TrimSpace(want) {
		t.Fatalf("recorded operations = %q, %v, want %q", actual, err, want)
	}
}
