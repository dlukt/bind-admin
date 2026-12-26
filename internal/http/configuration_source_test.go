package http

import (
	"bytes"
	"html"
	"log/slog"
	"maps"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

const configSourceComment = "private-source-comment"

func configurationSourceFixture(t *testing.T, fixture bindTestFixture) string {
	t.Helper()
	main := fixture.config.MainConfig
	data, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	original := "\r\n# " + configSourceComment + "\r\n" + strings.ReplaceAll(string(data), "\n", "\r\n")
	if err := os.WriteFile(main, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.config.Tools.RNDC, []byte(`#!/bin/sh
case "$*" in
reconfig) exit 0 ;;
status) printf '%s\n' 'server is up and running' ;;
*) exit 1 ;;
esac
`), 0o700); err != nil {
		t.Fatal(err)
	}
	return original
}

var (
	configRevisionInput = regexp.MustCompile(`name="revision" value="([^"]+)"`)
	configTextarea      = regexp.MustCompile(`(?s)<textarea[^>]+name="source"[^>]*>\n(.*?)</textarea>`)
)

func TestConfigurationSourceWorkflow(t *testing.T) {
	fixture := openBindTestFixture(t)
	main := fixture.config.MainConfig
	original := configurationSourceFixture(t, fixture)
	var logs bytes.Buffer
	history := openTestJournal(t)
	records := history.Recorder(slog.New(slog.NewJSONHandler(&logs, nil)))
	grants, err := access.ParseGrants(`{"reader-id":[{"kind":"configuration"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	const otherAdmin = "config-source-other-admin"
	sessions := maps.Clone(sampleSessions)
	sessions[otherAdmin] = sessions[adminToken]
	handler, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance, ReadGrants: grants}, sessions, records, history.Search)
	if err != nil {
		t.Fatal(err)
	}
	hidden := []string{configSourceComment}
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationPath, adminToken, false), 200, []string{"Edit source"}, hidden)
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationPath, readerToken, false), 200, nil, append(hidden, "Edit source"))
	target := configurationSourceURL(main)
	assertBindResponse(t, bindTestGET(handler, target, readerToken, false), 403, nil, hidden)
	assertBindResponse(t, bindTestGET(handler, target, "", false), 303, nil, hidden)
	assertBindResponse(t, bindTestGET(handler, configurationSourceURL(filepath.Join(fixture.dir, "rndc")), adminToken, false), 404, nil, hidden)
	editor := bindTestGET(handler, target, adminToken, false)
	assertBindResponse(t, editor, 200, []string{"Configuration source", "secret /* [redacted:2] */", "settings.conf"}, hidden)
	assertDocumentNonce(t, editor)
	csrf := documentCSRF(t, editor)
	revision := configRevisionInput.FindStringSubmatch(editor.Body.String())
	text := configTextarea.FindStringSubmatch(editor.Body.String())
	if len(revision) != 2 || len(text) != 2 {
		t.Fatal("source form has no content or revision")
	}
	source := html.UnescapeString(text[1])
	updated := strings.Replace(source, `; };`, `; }; acl editor_added { none; };`, 1)
	form := func(route, session string, enhanced bool, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		r := formRequest(route, fields)
		addFixtureSession(r, session)
		if enhanced {
			r.Header.Set(datastar.RequestHeader, "true")
		}
		return send(handler, r)
	}
	preview := func(session, token, edited string, enhanced bool) *httptest.ResponseRecorder {
		t.Helper()
		return form(layouts.ConfigurationPreviewPath, session, enhanced, url.Values{
			"csrf": {token}, "file": {main}, "revision": {revision[1]}, "source": {edited},
		})
	}
	assertBindResponse(t, preview(adminToken, "invalid-csrf", updated, false), 403, nil, hidden)
	otherCSRF := documentCSRF(t, bindTestGET(handler, target, otherAdmin, false))
	assertBindResponse(t, preview(otherAdmin, otherCSRF, updated, false), 409, []string{"Reopen this file"}, hidden)
	assertBindResponse(t, preview(adminToken, csrf, source, false), 200, []string{"The draft does not change any files."}, append(hidden, "Confirm activation"))
	assertBindResponse(t, preview(adminToken, csrf, updated+"\nkey next { secret \"private-new-value\"; };", false), 422,
		[]string{"protected values"}, append(hidden, "private-new-value", "Confirm activation"))

	malformed := strings.Replace(source, `include "settings.conf";`, `}`, 1)
	assertBindResponse(t, preview(adminToken, csrf, malformed, false), 422,
		[]string{"named.conf:3:1", "syntax or declaration error"}, append(hidden, "Confirm activation"))
	rec := preview(adminToken, csrf, updated, true)
	assertBindResponse(t, rec, 200, []string{"editor_added", "[redacted]", "rndc reconfig", "Confirm activation"}, hidden)
	if rec.Header().Get("Datastar-Selector") != "#"+pages.DraftPreviewID {
		t.Fatal("source preview did not use the draft patch adapter")
	}
	draft := confirmedZoneDraft(t, rec)
	confirm := func(route, session, token string) *httptest.ResponseRecorder {
		t.Helper()
		return form(route, session, false, url.Values{"draft": {draft}, "csrf": {token}})
	}
	assertBindResponse(t, confirm(layouts.DraftActivatePath, adminToken, csrf), 409, []string{"already used"}, hidden)
	assertBindResponse(t, confirm(layouts.ConfigurationActivatePath, otherAdmin, otherCSRF), 409, []string{"already used"}, hidden)
	assertBindResponse(t, confirm(layouts.ConfigurationActivatePath, adminToken, csrf), 200,
		[]string{"BIND activated the confirmed configuration."}, append(hidden, draft))
	want := strings.Replace(original, `; };`, `; }; acl editor_added { none; };`, 1)
	if saved, err := os.ReadFile(main); err != nil || string(saved) != want {
		t.Fatalf("configuration applied unexpected bytes: %v", err)
	}
	assertBindResponse(t, confirm(layouts.ConfigurationActivatePath, adminToken, csrf), 409, []string{"already used"}, hidden)
	assertBindResponse(t, preview(adminToken, csrf, updated, false), 409, []string{"Reopen this file"}, hidden)

	journal := bindTestGET(handler, layouts.JournalPath, adminToken, false)
	assertBindResponse(t, journal, 200, []string{main, "Preview configuration draft", "Activate configuration draft"},
		append(hidden, revision[1], draft, "editor_added", "private-new-value"))
	for _, value := range []string{bindTestSecret, configSourceComment, revision[1], csrf, draft, "editor_added", "private-new-value"} {
		if strings.Contains(logs.String(), value) {
			t.Fatal("configuration input or its tokens were written to the journal")
		}
	}
}
