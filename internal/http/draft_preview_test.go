package http

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/miekg/dns"
)

const draftFixtureApex = "$TTL 300\n@ SOA ns hostmaster 1 1h 15m 1w 5m\n@ NS ns\nns A 192.0.2.1\n"

func TestDraftPreviewResponses(t *testing.T) {
	fixture := openBindTestFixture(t)
	const original = draftFixtureApex + "www A 192.0.2.2 ; private-draft-comment\n" +
		"notice TXT private-original-token\n" +
		"$GENERATE 1-2 item-$ A 192.0.2.$\n"
	if err := os.WriteFile(filepath.Join(fixture.dir, "internal.db"), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	h := bindTestHandler(t, fixture)
	csrf := documentCSRF(t, bindTestGET(h, "/zones", adminToken, false))
	readerCSRF := documentCSRF(t, bindTestGET(h, "/zones", readerToken, false))
	digest := sha256.Sum256([]byte(original))
	zone := bind.ZoneID{View: "internal", Name: "example.test"}
	const submittedSecret = `"private-submitted-token </pre><script>window.injected=1</script>"`
	changes := []bind.DraftChange{
		{Zone: zone, RRsets: []bind.RRsetChange{{RRsetKey: bind.RRsetKey{Owner: "www", Type: dns.TypeA}, TTL: 300, RData: []string{"192.0.2.9"}}}},
		{Zone: zone, RRsets: []bind.RRsetChange{{RRsetKey: bind.RRsetKey{Owner: "notice", Type: dns.TypeTXT}, TTL: 300, RData: []string{submittedSecret}}}},
	}
	payload := func(changes []bind.DraftChange) string {
		t.Helper()
		encoded, err := json.Marshal(changes)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	makeForm := func(session, token, body string) *http.Request {
		r := formRequest(draftPreviewPath, url.Values{"csrf": {token}, "changes": {body}})
		r.Header.Set("Accept-Language", "de")
		if session != "" {
			addFixtureSession(r, session)
		}
		return r
	}
	hidden := []string{"private-draft-comment", "private-original-token", "private-submitted-token", "window.injected", hex.EncodeToString(digest[:])}
	visible := []string{"Betroffene Views", "Geladene SOA-Serial", "1301", "Vorgeschlagene SOA-Serial", "1302", "192.0.2.9", "rndc reload", "[redacted]",
		"BIND-Prüfung", "named-checkconf -z", "named-checkzone", "Bestanden", `id="` + pages.DraftPreviewID + `"`}
	verifyPreview := func(rec *httptest.ResponseRecorder, visible []string) {
		t.Helper()
		assertBindResponse(t, rec, http.StatusOK, visible, hidden)
		if rec.Header().Get("Content-Language") != "de" || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
			t.Errorf("unexpected preview headers: %v", rec.Header())
		}
	}
	full := send(h, makeForm(adminToken, csrf, payload(changes)))
	verifyPreview(full, append(visible, "Entwurfsvorschau", `lang="de"`))
	if !strings.Contains(full.Header().Get("Content-Security-Policy"), "nonce-") {
		t.Fatal("preview document has no nonce CSP")
	}
	form := makeForm(adminToken, csrf, payload(changes))
	form.Header.Set(datastar.RequestHeader, "true")
	patch := send(h, form)
	verifyPreview(patch, visible)
	if patch.Header().Get("Datastar-Selector") != "#"+pages.DraftPreviewID || strings.Contains(patch.Body.String(), "<html") {
		t.Fatal("enhanced request did not return the preview fragment")
	}

	request := fixtureRequest(http.MethodPost, draftPreviewPath, strings.NewReader(`{"changes":`+payload(changes)+`}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Language", "de")
	request.Header.Set(csrfHeader, csrf)
	request.Header.Set(datastar.RequestHeader, "true")
	addFixtureSession(request, adminToken)
	verifyPreview(send(h, request), visible)

	assertBindResponse(t, send(h, makeForm("", "", payload(changes))), http.StatusUnauthorized, nil, hidden)
	assertBindResponse(t, send(h, makeForm(readerToken, readerCSRF, payload(changes))), http.StatusForbidden, nil, hidden)
	assertBindResponse(t, send(h, makeForm(adminToken, "wrong-csrf", payload(changes))), http.StatusForbidden, nil, hidden)
	assertBindResponse(t, send(h, makeForm(adminToken, csrf, `[{"unknown":"private-submitted-token"}]`)),
		http.StatusBadRequest, []string{"eingereichten Änderungen"}, hidden)

	generated := changes[:1:1]
	generated = append(generated, bind.DraftChange{Zone: zone, RRsets: []bind.RRsetChange{{
		RRsetKey: bind.RRsetKey{Owner: "item-1", Type: dns.TypeA}, TTL: 300, RData: []string{"192.0.2.10"},
	}}})
	assertBindResponse(t, send(h, makeForm(adminToken, csrf, payload(generated))), http.StatusUnprocessableEntity,
		[]string{"Quelltextmodus", "internal.db:7:1"}, append(hidden, "$GENERATE", "192.0.2.10"))

	badRDATA := []bind.DraftChange{{Zone: zone, RRsets: []bind.RRsetChange{{
		RRsetKey: bind.RRsetKey{Owner: "www", Type: dns.TypeA}, TTL: 300, RData: []string{"private-submitted-token"},
	}}}}
	malformed := makeForm(adminToken, csrf, payload(badRDATA))
	malformed.Header.Set(datastar.RequestHeader, "true")
	assertBindResponse(t, send(h, malformed), http.StatusOK, []string{"Lesen der Zonendatei"}, hidden)

	ambiguous := strings.Replace(original, "hostmaster 1", "hostmaster 2147484949", 1)
	masterPath := filepath.Join(fixture.dir, "internal.db")
	if err := os.WriteFile(masterPath, []byte(ambiguous), 0o600); err != nil {
		t.Fatal(err)
	}
	assertBindResponse(t, send(h, makeForm(adminToken, csrf, payload(changes))), http.StatusUnprocessableEntity,
		[]string{"RFC 1982"}, append(hidden, "Vorgeschlagene SOA-Serial"))
	if err := os.WriteFile(masterPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	checkConf := `#!/bin/sh
for arg do path=$arg; done
printf '%s:1: unknown option "private-checker-output"\n' "$path" >&2
exit 1
`
	if err := os.WriteFile(fixture.config.Tools.CheckConf, []byte(checkConf), 0o700); err != nil {
		t.Fatal(err)
	}
	checkVisible := []string{"BIND-Prüfung", "Fehlgeschlagen", "named.conf:1", "unknown option", "Maskierter Dateidiff"}
	checkHidden := append(hidden, "private-checker-output", "/proc/self/fd/", "named-checkconf -z")
	assertBindResponse(t, send(h, makeForm(adminToken, csrf, payload(changes))), http.StatusUnprocessableEntity, checkVisible, checkHidden)
	checkPatch := makeForm(adminToken, csrf, payload(changes))
	checkPatch.Header.Set(datastar.RequestHeader, "true")
	assertBindResponse(t, send(h, checkPatch), http.StatusOK, checkVisible, checkHidden)
	if data, err := os.ReadFile(filepath.Join(fixture.dir, "internal.db")); err != nil || string(data) != original {
		t.Fatalf("preview modified the masterfile: %v", err)
	}
}

// Exercise the Datastar response in the existing authenticated Chromium test.
// This small form stands in for the editor that will submit the draft.
func checkDraftPreviewBrowser(t *testing.T, ctx context.Context, browser *cdpConn, session string, fixture bindTestFixture) {
	t.Helper()
	master := draftFixtureApex + "www A 192.0.2.2 ; private-browser-comment\n"
	if err := os.WriteFile(filepath.Join(fixture.dir, "internal.db"), []byte(master), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := browser.eval(ctx, session, fmt.Sprintf(`
		(() => {
			const form = document.createElement('form');
			form.id = 'draft-preview-fixture';
			form.setAttribute('data-on:submit__prevent', "@post('/zones/preview', {contentType: 'form'})");
			const csrf = document.querySelector('#sign-out-form [name=csrf]').cloneNode();
			const changes = document.createElement('input');
			changes.type = 'hidden';
			changes.name = 'changes';
			changes.value = JSON.stringify([{
				zone: {view: 'internal', name: 'example.test'},
				rrsets: [{owner: 'www', type: 1, ttl: 300, rdata: ['192.0.2.9']}],
			}]);
			form.append(csrf, changes);
			const preview = document.createElement('div');
			preview.id = %q;
			document.querySelector('#main').append(form, preview);
			window.previewDocumentNonce = document.scripts[0].nonce;
		})();`, pages.DraftPreviewID)); err != nil {
		t.Fatal(err)
	}
	if err := browser.eval(ctx, session, `document.getElementById('draft-preview-fixture').requestSubmit()`); err != nil {
		t.Fatal(err)
	}
	if err := browser.waitExpr(ctx, session, fmt.Sprintf(`(() => {
		const preview = document.getElementById(%q);
		return preview.textContent.includes('192.0.2.9') && preview.textContent.includes('[redacted]')
			&& preview.textContent.includes('named-checkzone') && preview.textContent.includes('Passed')
			&& /Proposed SOA serial\s+1302/.test(preview.textContent)
			&& !preview.outerHTML.includes('private-browser-comment')
			&& document.scripts[0].nonce === window.previewDocumentNonce;
	})()`, pages.DraftPreviewID)); err != nil {
		t.Fatal(err)
	}
}
