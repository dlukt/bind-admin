package http

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/appconfig"
	"github.com/dlukt/bind-admin/internal/journal"
)

func openTestJournal(t *testing.T) *journal.Store {
	t.Helper()
	store, err := journal.Open(t.Context(), appconfig.DatabaseConfig{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestJournalHistoryUsesCurrentAccess(t *testing.T) {
	history := openTestJournal(t)
	record := history.Recorder(slog.New(slog.DiscardHandler))
	grants, err := access.ParseGrants(`{
		"reader-id":[{"kind":"zones","id":"internal/IN/example."},{"kind":"configuration","id":"/etc/bind/main.conf"}],
		"other-reader-id":[{"kind":"zones"}]
	}`)
	if err != nil {
		t.Fatal(err)
	}
	const accountID = "44d96b2e-fa81-4a05-989d-bdcc69cddfe9"
	const recordedActor = "66f98460-410a-4383-88ef-440b123679a5"
	old := time.Date(2026, 12, 12, 23, 59, 59, 999999000, time.UTC)
	for _, target := range []access.Object{
		{Kind: access.Zones}, {Kind: access.Zones, ID: "internal/IN/example."},
		{Kind: access.Zones, ID: "external/IN/example."}, {Kind: access.Zones, ID: "internal/CH/example."},
		{Kind: access.Configuration, ID: "/etc/bind/main.conf"}, {Kind: access.Configuration, ID: "/etc/bind/private.conf"},
		{Kind: access.Account, ID: accountID},
	} {
		record(t.Context(), journal.Event{Actor: recordedActor, Time: old, Target: target, Action: journal.ViewPage, Result: journal.Failed})
	}
	record(t.Context(), journal.Event{
		Actor: recordedActor, Time: old.Add(time.Microsecond), Target: access.Object{Kind: access.Zones, ID: "internal/IN/example."},
		Action: journal.ViewPage, Result: journal.Succeeded,
	})
	// Simulate malformed metadata in a historical record.
	const legacySecret = "raw-invitation-secret"
	record(t.Context(), journal.Event{
		Actor: legacySecret, Time: old, Target: access.Object{Kind: access.Account, ID: legacySecret},
		Action: journal.Action(legacySecret), Result: journal.Failed,
	})
	app := func(grants access.Grants) http.Handler {
		t.Helper()
		h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", ReadGrants: grants}, sampleSessions, record, history.Search)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	get := func(t *testing.T, h http.Handler, token, query string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := fixtureRequest(http.MethodGet, "/journal"+query, nil)
		req.Header.Set("Accept-Language", "de")
		if token != "" {
			addFixtureSession(req, token)
		}
		res := send(h, req)
		if res.Code != status || !strings.Contains(res.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("journal request returned status %d and cache instructions %q", res.Code, res.Header().Get("Cache-Control"))
		}
		return res
	}
	h := app(grants)
	if res := get(t, h, "", "", http.StatusSeeOther); res.Header().Get("Location") != "/login" {
		t.Fatal("an anonymous request was not redirected to sign in")
	}
	get(t, h, "unknown-role", "", http.StatusForbidden)
	reader := get(t, h, readerToken, "?from=2026-12-12&through=2026-12-12", http.StatusOK)
	assertDocumentNonce(t, reader)
	view := reader.Body.String()
	if !strings.Contains(view, `<h1>Änderungsverlauf</h1>`) || !strings.Contains(view, "12.12.2026 23:59:59") {
		t.Fatal("journal omitted the localized title or UTC time")
	}
	for _, want := range []string{"internal/IN/example.", "/etc/bind/main.conf", recordedActor, `data-journal-result="failed"`} {
		if !strings.Contains(view, want) {
			t.Errorf("reader is missing visible journal value %q", want)
		}
	}
	for _, hidden := range []string{"external/IN/example.", "internal/CH/example.", "/etc/bind/private.conf", accountID, legacySecret, `data-journal-result="succeeded"`} {
		if strings.Contains(view, hidden) {
			t.Errorf("reader could see an out-of-scope journal value %q", hidden)
		}
	}
	if body := get(t, h, "other-reader", "?target=Zonen", http.StatusOK).Body.String(); strings.Count(body, `data-journal-result="failed"`) != 1 || strings.Contains(body, "internal/IN/example.") {
		t.Fatal("a category grant must not expose individual zones")
	}
	for _, tc := range []struct {
		name, token, query string
		handler            http.Handler
	}{
		{"filtered hidden object", readerToken, "?target=external", h},
		{"masked actor cannot be found", adminToken, "?actor=" + legacySecret, h},
		{"masked target cannot be found", adminToken, "?target=" + legacySecret, h},
		{"revoked object grant", readerToken, "?target=internal", app(access.Grants{})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view := get(t, tc.handler, tc.token, tc.query, http.StatusOK).Body.String()
			if !strings.Contains(view, `id="journal-empty"`) || strings.Contains(view, `id="journal-entries"`) {
				t.Fatal("search found an inaccessible value")
			}
		})
	}
	admin := get(t, h, adminToken, "?from=2026-12-12&through=2026-12-12", http.StatusOK).Body.String()
	for _, want := range []string{"external/IN/example.", "internal/CH/example.", "/etc/bind/private.conf", accountID, "Maskiert"} {
		if !strings.Contains(admin, want) {
			t.Errorf("administrator is missing journal value %q", want)
		}
	}
	if strings.Contains(admin, legacySecret) {
		t.Fatal("administrator received raw historical metadata")
	}
	filter := url.Values{
		"actor": {strings.ToUpper(recordedActor[:8])}, "target": {"EXAMPLE."}, "action": {"page.view"},
		"result": {"succeeded"}, "from": {"2026-12-13"}, "through": {"2026-12-13"},
	}
	filtered := get(t, h, readerToken, "?"+filter.Encode(), http.StatusOK).Body.String()
	if !strings.Contains(filtered, `datetime="2026-12-13T00:00:00Z"`) || strings.Contains(filtered, `data-journal-result="failed"`) {
		t.Fatal("combined journal filters missed the one matching row")
	}
	for _, invalid := range []string{"?actor=a&actor=b", "?from=2026-12-13&through=2026-12-12", "?action=invalid", "?result=unknown", "?before=4.-1", "?target=%00"} {
		view := get(t, h, adminToken, invalid, http.StatusBadRequest).Body.String()
		if !strings.Contains(view, "Prüfen Sie die Suchbegriffe") || strings.Contains(view, `id="journal-entries"`) {
			t.Fatal("invalid filters did not produce the localized validation error")
		}
	}
}
