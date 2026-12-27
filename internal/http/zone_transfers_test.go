package http

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func TestZoneTransferChecksRoleCSRFAndExactTarget(t *testing.T) {
	fixture := openBindTestFixture(t)
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "replica.test."}
	conf := filepath.Join(fixture.dir, "internal-zones.conf")
	const secondary = `zone "replica.test" {
	type secondary;
	primaries { 192.0.2.53; };
	file "replica.db";
	masterfile-format text;
	notify no;
};
`
	original, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, append(original, secondary...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.dir, "replica.db"), []byte(draftFixtureApex+"www A 192.0.2.77\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(fixture.dir, "transfer-calls")
	rndc := fmt.Sprintf(`#!/bin/sh
case "$*" in
'zonestatus replica.test. IN internal')
  printf 'name: replica.test.\ntype: secondary\nserial: 40\nsecure: no\n' ;;
'refresh replica.test. IN internal')
  printf '%%s\n' "$*" >> %q ;;
'retransfer replica.test. IN internal')
  printf '%%s\n' 'sensitive-control-diagnostic' >&2
  exit 1 ;;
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
		func(_ context.Context, e journal.Event) { events = append(events, e) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	detail := zoneDetailPath(id, "secondary")
	adminPage := bindTestGET(h, detail, adminToken, false)
	assertBindResponse(t, adminPage, http.StatusOK,
		[]string{"192.0.2.77", "Edit records on the primary server.", layouts.ZoneTransferPath + "refresh", layouts.ZoneTransferPath + "retransfer"},
		[]string{layouts.ZoneTransferPath + "notify", layouts.ZoneSourcePath, "Add or edit RRsets"})
	readerPage := bindTestGET(h, detail, readerToken, false)
	assertBindResponse(t, readerPage, http.StatusOK, []string{"192.0.2.77", "Download zone"},
		[]string{layouts.ZoneTransferPath, layouts.SecondaryEditPath, "Add or edit RRsets"})
	assertBindResponse(t, bindTestGET(h, zonePath(layouts.ZoneRecordsPath, id, "secondary"), adminToken, false),
		http.StatusUnprocessableEntity, []string{"Edit records on the primary server."}, nil)
	assertBindResponse(t, bindTestGET(h, zonePath(layouts.ZoneSourcePath, id, "secondary"), adminToken, false),
		http.StatusUnprocessableEntity, []string{"Edit records on the primary server."}, nil)

	post := func(action, session, csrf, view string) *httptest.ResponseRecorder {
		t.Helper()
		r := formRequest(layouts.ZoneTransferPath+action, url.Values{
			"name": {id.Name}, "class": {id.Class}, "view": {view}, "type": {"secondary"}, csrfField: {csrf},
		})
		addFixtureSession(r, session)
		return send(h, r)
	}
	adminCSRF, readerCSRF := documentCSRF(t, adminPage), documentCSRF(t, readerPage)
	assertBindResponse(t, post("refresh", readerToken, readerCSRF, id.View), http.StatusForbidden, nil, nil)
	assertBindResponse(t, post("refresh", adminToken, "", id.View), http.StatusForbidden, nil, nil)
	assertBindResponse(t, post("refresh", adminToken, adminCSRF, "private-public"), http.StatusNotFound, nil, nil)
	assertBindResponse(t, post("notify", adminToken, adminCSRF, id.View), http.StatusUnprocessableEntity, nil, nil)
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatalf("rejected requests invoked refresh: %v", err)
	}

	queued := post("refresh", adminToken, adminCSRF, id.View)
	if queued.Code != http.StatusSeeOther || queued.Header().Get("Location") != detail {
		t.Fatalf("refresh response was %d, %s", queued.Code, queued.Header().Get("Location"))
	}
	logged, err := os.ReadFile(calls)
	if err != nil || string(logged) != "refresh replica.test. IN internal\n" {
		t.Fatalf("unexpected RNDC command: %s (%v)", logged, err)
	}
	assertBindResponse(t, post("retransfer", adminToken, adminCSRF, id.View), http.StatusServiceUnavailable,
		[]string{"BIND could not confirm the requested transfer action."}, []string{"sensitive-control-diagnostic"})
	want := []struct {
		action journal.Action
		result journal.Result
	}{
		{journal.NotifyZone, journal.Failed}, {journal.RefreshZone, journal.Succeeded}, {journal.RetransferZone, journal.Failed},
	}
	for i, event := range events[len(events)-len(want):] {
		if event.Action != want[i].action || event.Result != want[i].result ||
			event.Target != (access.Object{Kind: access.Zones, ID: id.GrantID()}) {
			t.Fatalf("incorrect journal event: %+v", event)
		}
	}
	// The installed version is checked on POST as well as when rendering.
	if err := os.WriteFile(fixture.config.Tools.Named, []byte("#!/bin/sh\nprintf 'BIND 9.18.30\\n'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	assertBindResponse(t, bindTestGET(h, detail, adminToken, true), http.StatusOK,
		[]string{"supported BIND 9.20 installation"}, []string{layouts.ZoneTransferPath})
	assertBindResponse(t, post("refresh", adminToken, adminCSRF, id.View), http.StatusServiceUnavailable,
		[]string{"supported BIND 9.20 installation"}, nil)
	if after, err := os.ReadFile(calls); err != nil || strings.Count(string(after), "\n") != 1 {
		t.Fatalf("unsupported BIND version invoked refresh: %s (%v)", after, err)
	}
}
