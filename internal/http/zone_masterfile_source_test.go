package http

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func TestMasterSourceRequiresEditorAndCurrentRevision(t *testing.T) {
	fixture := openBindTestFixture(t)
	path := filepath.Join(fixture.dir, "internal.db")
	const private = "; private masterfile note\r\nmessage TXT \"private source TXT\"\n"
	const original = draftFixtureApex + "www A 192.0.2.2\r\n" + private
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	h := bindTestHandler(t, fixture)
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	sourceURL := zoneSourcePath(id, "", 0)
	secrets := []string{"private masterfile note", "private source TXT"}
	assertBindResponse(t, bindTestGET(h, sourceURL, readerToken, false), http.StatusForbidden, nil, secrets)
	document := bindTestGET(h, sourceURL, adminToken, false)
	assertBindResponse(t, document, http.StatusOK, []string{"Edit masterfile source", "192.0.2.2", "[redacted:"}, secrets)
	revision := regexp.MustCompile(`name="source-revision" value="([a-f0-9]{64})"`).FindStringSubmatch(document.Body.String())
	if len(revision) != 2 {
		t.Fatal("source page did not issue a revision")
	}
	csrf := documentCSRF(t, document)
	form := url.Values{
		"csrf": {csrf}, "editor": {"master-source"}, "name": {id.Name}, "view": {id.View}, "class": {id.Class},
		"source-path": {path}, "source-revision": {revision[1]}, "master-source": {original + "extra A 192.0.2.9\n"},
	}
	preview := func(session string, input url.Values) *http.Request {
		r := formRequest(layouts.DraftPreviewPath, input)
		addFixtureSession(r, session)
		return r
	}
	assertBindResponse(t, send(h, preview(readerToken, form)), http.StatusForbidden, nil, secrets)
	validated := send(h, preview(adminToken, form))
	assertBindResponse(t, validated, http.StatusOK, []string{"Confirm activation", "192.0.2.9"}, secrets)
	draft := confirmedZoneDraft(t, validated)

	const concurrent = original + "; another editor saved this file\n"
	if err := os.WriteFile(path, []byte(concurrent), 0o600); err != nil {
		t.Fatal(err)
	}
	assertBindResponse(t, send(h, preview(adminToken, form)), http.StatusUnprocessableEntity,
		[]string{"Reopen the source editor"}, append(secrets, "Confirm activation"))
	confirm := formRequest(layouts.DraftActivatePath, url.Values{"csrf": {csrf}, "draft": {draft}})
	addFixtureSession(confirm, adminToken)
	assertBindResponse(t, send(h, confirm), http.StatusConflict, []string{"files or loaded SOA serial changed"}, append(secrets, "Confirm activation"))
	actual, err := os.ReadFile(path)
	if err != nil || string(actual) != concurrent || strings.Contains(string(actual), "192.0.2.9") {
		t.Fatalf("stale source changed the file: %v", err)
	}
}
