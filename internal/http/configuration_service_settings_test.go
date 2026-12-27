package http

import (
	"bytes"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func serviceSettingURL(t *testing.T, instance *bind.Instance, kind, name, view, directive string) (string, int, int) {
	t.Helper()
	settings, err := instance.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i, scope := range settings.Scopes {
		if scope.Kind == kind && scope.Name == name && scope.View == view {
			for j, row := range scope.Settings {
				if row.Name == directive {
					return layouts.ConfigurationSettingsURL(i, j), i, j
				}
			}
		}
	}
	t.Fatalf("no %s form in %s %s", directive, kind, name)
	return "", 0, 0
}

func TestConfigurationServiceSettingsWorkflow(t *testing.T) {
	fixture := openBindTestFixture(t)
	configurationSourceFixture(t, fixture)
	const protected = "Zml4dHVyZS10c2lnLWtleQ=="
	keyPath := filepath.Join(fixture.dir, "update-key.conf")
	key := `key "update.example." { algorithm hmac-sha256; secret "` + protected + `"; };` + "\n"
	if err := os.WriteFile(keyPath, []byte(key), 0o640); err != nil {
		t.Fatal(err)
	}
	const tlsCredential = "fixture-protected-tls-filename.pem"
	tlsPath := filepath.Join(fixture.dir, "tls-profile.conf")
	if err := os.WriteFile(tlsPath, []byte(`tls "fixture" { key-file "`+tlsCredential+`"; cert-file "cert.pem"; };`), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	history := openTestJournal(t)
	handler, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance}, sampleSessions,
		history.Recorder(slog.New(slog.NewJSONHandler(&logs, nil))), history.Search)
	if err != nil {
		t.Fatal(err)
	}

	hidden := []string{protected, tlsCredential, configSourceComment}
	keyForm, scope, index := serviceSettingURL(t, fixture.instance, bind.ConfigTSIGScope, "", "", "key")
	form := bindTestGET(handler, keyForm, adminToken, false)
	assertBindResponse(t, form, 200, []string{"Global TSIG keys", "Approved configuration file path"}, hidden)
	assertDocumentNonce(t, form)
	assertBindResponse(t, bindTestGET(handler, keyForm, readerToken, false), 403, nil, hidden)
	assertBindResponse(t, bindTestGET(handler, keyForm, "", false), 303, nil, hidden)
	csrf, revision := documentCSRF(t, form), configRevisionInput.FindStringSubmatch(form.Body.String())
	if len(revision) != 2 {
		t.Fatal("the TSIG form has no session-bound revision")
	}
	values := url.Values{
		"csrf": {csrf}, "revision": {revision[1]}, "scope": {strconv.Itoa(scope)}, "setting": {strconv.Itoa(index)}, "value": {keyPath},
	}
	post := func(route, owner string, enhanced bool, fields url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := formRequest(route, fields)
		addFixtureSession(req, owner)
		if enhanced {
			req.Header.Set(datastar.RequestHeader, "true")
		}
		return send(handler, req)
	}

	assertBindResponse(t, post(layouts.ConfigurationSettingsPreviewPath, readerToken, false, values), 403, nil, hidden)
	values.Set("csrf", "invalid-csrf")
	assertBindResponse(t, post(layouts.ConfigurationSettingsPreviewPath, adminToken, false, values), 403, nil, hidden)
	values.Set("csrf", csrf)
	values.Set("value", filepath.Join(t.TempDir(), "outside.conf"))
	assertBindResponse(t, post(layouts.ConfigurationSettingsPreviewPath, adminToken, false, values), 422,
		[]string{"approved directories"}, append(hidden, "outside.conf", "Confirm activation"))
	values.Set("value", keyPath)
	patched := post(layouts.ConfigurationSettingsPreviewPath, adminToken, true, values)
	assertBindResponse(t, patched, 200, []string{"Confirm activation", "rndc reconfig", "update-key.conf"}, hidden)
	offered := confirmedZoneDraft(t, patched)
	assertBindResponse(t, post(layouts.ConfigurationActivatePath, adminToken, false, url.Values{"csrf": {csrf}, "draft": {offered}}), 200,
		[]string{"BIND activated the confirmed configuration."}, append(hidden, offered))
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatal("TSIG attachment changed the source file permissions")
	}
	if bytes, err := os.ReadFile(keyPath); err != nil || string(bytes) != key {
		t.Fatal("TSIG attachment changed the source file bytes")
	}

	algorithmForm, _, _ := serviceSettingURL(t, fixture.instance, bind.ConfigTSIGScope, "", "", "algorithm")
	rec := bindTestGET(handler, algorithmForm, adminToken, false)
	assertBindResponse(t, rec, 200, []string{"hmac-sha256"}, hidden)
	policyForm, _, _ := serviceSettingURL(t, fixture.instance, bind.ConfigZoneScope, "example.test", "internal", "update-policy")
	assertBindResponse(t, bindTestGET(handler, policyForm, adminToken, false), 200,
		[]string{"example.test (internal/IN)", "Ordered update rules"}, hidden)

	tlsForm, scope, index := serviceSettingURL(t, fixture.instance, bind.ConfigNewTLSScope, "", "", "tls")
	rec = bindTestGET(handler, tlsForm, adminToken, false)
	revision = configRevisionInput.FindStringSubmatch(rec.Body.String())
	if len(revision) != 2 {
		t.Fatal("the TLS form has no session-bound revision")
	}
	values.Set("revision", revision[1])
	values.Set("scope", strconv.Itoa(scope))
	values.Set("setting", strconv.Itoa(index))
	values.Set("value", tlsPath)
	assertBindResponse(t, post(layouts.ConfigurationSettingsPreviewPath, adminToken, false, values), 422,
		[]string{"approved directories"}, append(hidden, "Confirm activation"))

	assertBindResponse(t, bindTestGET(handler, layouts.JournalPath, adminToken, false), 200,
		[]string{"Preview configuration draft", "Activate configuration draft"}, append(hidden, offered))
	for _, value := range append(hidden, csrf, offered, revision[1]) {
		if strings.Contains(logs.String(), value) {
			t.Fatal("the journal recorded a protected value or token")
		}
	}
}
