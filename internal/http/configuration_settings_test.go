package http

import (
	"bytes"
	"log/slog"
	"maps"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func TestConfigurationSettingsWorkflow(t *testing.T) {
	fixture := openBindTestFixture(t)
	main := configurationSourceFixture(t, fixture)
	options := filepath.Join(fixture.dir, "settings.conf")
	before, err := os.ReadFile(options)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := fixture.instance.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var recursion, listener int
	for index, row := range settings.Scopes[0].Settings {
		switch {
		case row.Name == "recursion":
			recursion = index
		case row.Name == "listen-on" && row.Configured:
			listener = index
		}
	}
	grants, err := access.ParseGrants(`{"reader-id":[{"kind":"configuration"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	const otherAdmin = "config-settings-other-admin"
	sessions := maps.Clone(sampleSessions)
	sessions[otherAdmin] = sessions[adminToken]
	var logs bytes.Buffer
	history := openTestJournal(t)
	handler, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance, ReadGrants: grants}, sessions,
		history.Recorder(slog.New(slog.NewJSONHandler(&logs, nil))), history.Search)
	if err != nil {
		t.Fatal(err)
	}
	const title = "Server and view settings"
	target := layouts.ConfigurationSettingsURL(0, recursion)
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationPath, adminToken, false), 200, []string{title}, nil)
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationPath, readerToken, false), 200, nil, []string{title})
	assertBindResponse(t, bindTestGET(handler, target, "", false), 303, nil, []string{options})
	assertBindResponse(t, bindTestGET(handler, target, readerToken, false), 403, nil, []string{options})
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationSettingsPath+"?scope=0&scope=1", adminToken, false), 400, nil, []string{options})
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationSettingsURL(1, -1), adminToken, false), 200,
		[]string{"View internal (IN)", "Inherited from global options", "settings.conf:3:3"}, nil)
	assertBindResponse(t, bindTestGET(handler, layouts.ConfigurationSettingsURL(0, listener), adminToken, false), 200,
		[]string{"Address match list", "TLS profile", "127.0.0.1;"}, []string{"HTTP profile"})
	form := bindTestGET(handler, target, adminToken, false)
	assertBindResponse(t, form, 200, []string{title, "recursion", "Global options", "settings.conf:3:3", "Edit source"}, []string{configSourceComment})
	assertDocumentNonce(t, form)
	csrf, revision := documentCSRF(t, form), configRevisionInput.FindStringSubmatch(form.Body.String())
	if len(revision) != 2 {
		t.Fatal("structured configuration form has no revision")
	}
	base := url.Values{"csrf": {csrf}, "scope": {"0"}, "setting": {strconv.Itoa(recursion)}, "revision": {revision[1]}, "value": {"yes"}}
	submit := func(route, owner string, enhanced bool, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		r := formRequest(route, fields)
		addFixtureSession(r, owner)
		if enhanced {
			r.Header.Set(datastar.RequestHeader, "true")
		}
		return send(handler, r)
	}
	preview := func(owner string, enhanced bool, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		return submit(layouts.ConfigurationSettingsPreviewPath, owner, enhanced, fields)
	}
	assertBindResponse(t, preview(readerToken, false, base), 403, nil, []string{options})
	forged := maps.Clone(base)
	forged.Set("csrf", "bad-token")
	assertBindResponse(t, preview(adminToken, false, forged), 403, nil, []string{options})
	forged.Set("csrf", documentCSRF(t, bindTestGET(handler, target, otherAdmin, false)))
	assertBindResponse(t, preview(otherAdmin, false, forged), 409, []string{"The configuration changed"}, []string{"Confirm activation"})
	forged.Set("csrf", csrf)
	forged.Set("setting", strconv.Itoa(listener))
	assertBindResponse(t, preview(adminToken, false, forged), 409, []string{"The configuration changed"}, []string{"Confirm activation"})
	invalid := maps.Clone(base)
	invalid.Set("value", "perhaps")
	assertBindResponse(t, preview(adminToken, false, invalid), 422, []string{"Check the setting"}, []string{"Confirm activation", "perhaps"})
	checked := preview(adminToken, false, base)
	assertBindResponse(t, checked, 200, []string{"rndc reconfig", "recursion yes", "Confirm activation", "settings.conf"}, []string{configSourceComment})
	assertDocumentNonce(t, checked)
	patched := preview(adminToken, true, base)
	assertBindResponse(t, patched, 200, []string{"recursion yes", "Confirm activation"}, []string{configSourceComment})
	if patched.Header().Get("Datastar-Selector") != "#"+pages.DraftPreviewID {
		t.Fatal("structured preview did not use the draft patch adapter")
	}
	if live, err := os.ReadFile(options); err != nil || string(live) != string(before) {
		t.Fatalf("preview changed the live configuration: %v", err)
	}
	confirmed := url.Values{"csrf": {csrf}, "draft": {confirmedZoneDraft(t, patched)}}
	assertBindResponse(t, submit(layouts.ConfigurationActivatePath, adminToken, false, confirmed), 200,
		[]string{"BIND activated the confirmed configuration."}, []string{configSourceComment})
	if live, err := os.ReadFile(options); err != nil || string(live) != strings.Replace(string(before), "recursion no;", "recursion yes;", 1) {
		t.Fatalf("activation changed unexpected bytes: %v", err)
	}
	if live, err := os.ReadFile(fixture.config.MainConfig); err != nil || string(live) != main {
		t.Fatalf("activation changed the including configuration: %v", err)
	}
	assertBindResponse(t, preview(adminToken, false, base), 409, []string{"The configuration changed"}, []string{"Confirm activation"})
	assertBindResponse(t, bindTestGET(handler, layouts.JournalPath, adminToken, false), 200,
		[]string{options, "Preview configuration draft", "Activate configuration draft"}, []string{revision[1], configSourceComment})
	for _, secret := range []string{revision[1], csrf, bindTestSecret, configSourceComment} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("the journal recorded a configuration value or token")
		}
	}
}
