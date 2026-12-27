package http

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/miekg/dns"
)

func TestZoneRRsetsReadGrantAndExport(t *testing.T) {
	fixture := openBindTestFixture(t)
	const data = draftFixtureApex + `www A 192.0.2.9 ; private-zone-comment
notice TXT "published <mark>text</mark> ; intact"
custom TYPE65280 \# 2 AB09
$INCLUDE browse-only-child.db
`
	for name, content := range map[string]string{
		"internal.db": data, "browse-only-child.db": "ipv6 AAAA 2001:db8::1 ; private-include-comment\n",
	} {
		if err := os.WriteFile(filepath.Join(fixture.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := bindTestHandler(t, fixture)
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	detail := zoneDetailPath(id, "primary")
	export := zonePath(layouts.ZoneExportPath, id, "primary")
	private := []string{"private-zone-comment", "browse-only-child.db", "private-include-comment", "<mark>"}
	assertBindResponse(t, bindTestGET(h, detail, readerToken, false), 200,
		[]string{"Resource record sets", "published &lt;mark&gt;text&lt;/mark&gt; ; intact", "TYPE65280", "2001:db8::1", "Download zone"},
		append(private, "Add or edit RRsets", "Remove zone"))
	assertBindResponse(t, bindTestGET(h, detail+"&q=published", readerToken, true), 200,
		[]string{"datastar-patch-elements", "notice.example.test."},
		append(private, "custom.example.test.", "ipv6.example.test.", "192.0.2.9"))
	assertBindResponse(t, bindTestGET(h, zonePath(layouts.ZoneRecordsPath, id, "primary"), readerToken, false), 403, nil, private)
	assertBindResponse(t, bindTestGET(h, layouts.ZoneCreatePath, readerToken, false), 403, nil, private)
	assertBindResponse(t, bindTestGET(h, layouts.ZoneImportPath, readerToken, false), 403, nil, private)
	denied := zonePath(layouts.ZoneExportPath, bind.ZoneID{View: "private-public", Class: "IN", Name: id.Name}, "primary")
	assertBindResponse(t, bindTestGET(h, denied, readerToken, false), 403, nil, append(private, "192.0.2.9"))
	assertBindResponse(t, bindTestGET(h, export, "", false), 303, nil, private)

	rec := bindTestGET(h, export, readerToken, false)
	if rec.Code != 200 || rec.Header().Get("Content-Disposition") != "attachment; filename=example.test.db" ||
		rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("export returned %d and %v", rec.Code, rec.Header())
	}
	for _, secret := range []string{"private-zone-comment", "browse-only-child.db", "private-include-comment", bindTestSecret} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("export contains source metadata %q", secret)
		}
	}
	exported := make(map[string]dns.RR)
	parser := dns.NewZoneParser(strings.NewReader(rec.Body.String()), ".", "")
	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		exported[rr.Header().Name] = rr
	}
	if err := parser.Err(); err != nil {
		t.Fatal(err)
	}
	txt, _ := exported["notice.example.test."].(*dns.TXT)
	unknown, _ := exported["custom.example.test."].(*dns.RFC3597)
	ipv6, _ := exported["ipv6.example.test."].(*dns.AAAA)
	if txt == nil || len(txt.Txt) != 1 || txt.Txt[0] != "published <mark>text</mark> ; intact" ||
		unknown == nil || !strings.EqualFold(unknown.Rdata, "ab09") || ipv6 == nil || ipv6.AAAA.String() != "2001:db8::1" {
		t.Fatalf("unexpected record export: %v", exported)
	}
}

func TestInlineSigningSourceAndLiveStatus(t *testing.T) {
	fixture := openBindTestFixture(t)
	for name, content := range map[string]string{
		"internal-zones.conf": "zone \"example.test\" { type primary; file \"internal.db\"; dnssec-policy default; };\n",
		"internal.db":         draftFixtureApex + "www A 192.0.2.9\n",
		"internal.db.signed":  draftFixtureApex + "www A 198.51.100.55\n",
	} {
		if err := os.WriteFile(filepath.Join(fixture.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rndc := fixture.config.Tools.RNDC
	output, err := os.ReadFile(rndc)
	if err != nil {
		t.Fatal(err)
	}
	newStatus := strings.Replace(string(output), "'serial: 1301' 'secure: no'",
		"'files: internal.db' 'serial: 1301' 'signed serial: 1305' 'secure: yes' 'inline signing: yes' 'dynamic: no'", 1)
	if err := os.WriteFile(rndc, []byte(newStatus), 0o700); err != nil {
		t.Fatal(err)
	}
	h := bindTestHandler(t, fixture)
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	detail := zoneDetailPath(id, "primary")
	facts := []string{"Unsigned source", "internal.db", "Unsigned SOA serial", "1301", "Signed SOA serial", "1305",
		"Inline signing", "DNSSEC signed", "192.0.2.9"}
	hidden := []string{"internal.db.signed", "198.51.100.55", "Remove zone"}
	assertBindResponse(t, bindTestGET(h, detail, adminToken, false), 200,
		append(append([]string(nil), facts...), "Add or edit RRsets", "Edit masterfile source"), hidden)
	assertBindResponse(t, bindTestGET(h, detail, readerToken, true), 200, facts,
		append(append([]string(nil), hidden...), "Add or edit RRsets", "Edit masterfile source"))
	source := zoneSourcePath(id, "", 0)
	assertBindResponse(t, bindTestGET(h, source, adminToken, false), 200, []string{"192.0.2.9"}, hidden)
	assertBindResponse(t, bindTestGET(h, source, readerToken, false), 403, nil, hidden)
}

var zoneDraftInput = regexp.MustCompile(`name="draft" value="([A-Za-z0-9]+)"`)

func confirmedZoneDraft(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	match := zoneDraftInput.FindStringSubmatch(rec.Body.String())
	if len(match) != 2 {
		t.Fatalf("response %d has no draft confirmation", rec.Code)
	}
	return match[1]
}

func TestZoneDraftConfirmationIsSessionBoundAndSingleUse(t *testing.T) {
	fixture := openBindTestFixture(t)
	masterPath := filepath.Join(fixture.dir, "internal.db")
	const original = draftFixtureApex + "www A 192.0.2.2\n"
	if err := os.WriteFile(masterPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	const otherSession = "second-administrator-session"
	sessions := maps.Clone(sampleSessions)
	sessions[otherSession] = sessions[adminToken]
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", BIND: fixture.instance}, sessions, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	csrf := documentCSRF(t, bindTestGET(h, "/zones", adminToken, false))
	form := url.Values{
		"csrf": {csrf}, "editor": {"rrsets"}, "name": {"example.test."}, "view": {"internal"}, "class": {"IN"},
		"rrset-row": {"0", "1"}, "rrset-0-original": {"A:www.example.test."}, "rrset-0-owner": {"www"},
		"rrset-0-type": {"A"}, "rrset-0-ttl": {"300"}, "rrset-0-rdata": {"192.0.2.42"},
		"rrset-1-owner": {"hello"}, "rrset-1-type": {"TXT"}, "rrset-1-ttl": {"300"}, "rrset-1-rdata": {`"never-render-in-preview"`},
	}
	preview := formRequest(layouts.DraftPreviewPath, form)
	addFixtureSession(preview, adminToken)
	rec := send(h, preview)
	assertBindResponse(t, rec, 200,
		[]string{"192.0.2.42", "Confirm activation", "example.test. · internal · IN", "named-checkzone"},
		[]string{"never-render-in-preview"})
	token := confirmedZoneDraft(t, rec)
	confirm := func(session, csrf string, fields url.Values, enhanced bool) *httptest.ResponseRecorder {
		r := formRequest(layouts.DraftActivatePath, fields)
		if csrf != "" {
			r.Header.Set(csrfHeader, csrf)
		}
		if enhanced {
			r.Header.Set(datastar.RequestHeader, "true")
		}
		addFixtureSession(r, session)
		return send(h, r)
	}
	readerCSRF := documentCSRF(t, bindTestGET(h, "/", readerToken, false))
	foreignCSRF := documentCSRF(t, bindTestGET(h, "/zones", otherSession, false))
	payload := url.Values{"draft": {token}}
	assertBindResponse(t, confirm(readerToken, readerCSRF, payload, true), 403, nil, []string{token})
	assertBindResponse(t, confirm(adminToken, "", payload, false), 403, nil, []string{token})
	assertBindResponse(t, confirm(otherSession, foreignCSRF, payload, false), 409, []string{"confirmation has expired"}, []string{token})
	tampered := url.Values{"draft": {token}, "changes": {"cannot-replace-confirmed-candidate"}}
	assertBindResponse(t, confirm(adminToken, csrf, tampered, false), 400, nil, []string{token, tampered.Get("changes")})

	const changed = draftFixtureApex + "www A 192.0.2.3 ; private-concurrent-comment\n"
	if err := os.WriteFile(masterPath, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	conflict := confirm(adminToken, csrf, payload, true)
	assertBindResponse(t, conflict, 200, []string{"files or loaded SOA serial changed", "192.0.2.3", "192.0.2.42", "Confirm activation"},
		[]string{token, "never-render-in-preview", "private-concurrent-comment"})
	if conflict.Header().Get("Datastar-Selector") != "#"+pages.DraftPreviewID {
		t.Fatalf("unexpected enhanced conflict headers %v", conflict.Header())
	}
	fresh := confirmedZoneDraft(t, conflict)
	assertBindResponse(t, confirm(adminToken, csrf, payload, false), 409, []string{"already used"}, []string{fresh})
	// The fixture has no DNS targets. Even a verified candidate must fail
	// closed before installation when activation cannot observe its view.
	assertBindResponse(t, confirm(adminToken, csrf, url.Values{"draft": {fresh}}, false), 422,
		[]string{"BIND_DNS_TARGETS", "dns-target", "example.test. · internal · IN"}, []string{fresh, "never-render-in-preview"})
	assertBindResponse(t, confirm(adminToken, csrf, url.Values{"draft": {fresh}}, false), 409, []string{"already used"}, nil)
	if bytes, err := os.ReadFile(masterPath); err != nil || string(bytes) != changed {
		t.Fatalf("confirmation wrote files after an invalid or blocked activation: %v", err)
	}
}

func TestInvalidFileCandidateHasDiagnosticsWithoutConfirmation(t *testing.T) {
	fixture := openBindTestFixture(t)
	path := filepath.Join(fixture.dir, "internal.db")
	if err := os.WriteFile(path, []byte(draftFixtureApex+"www A 192.0.2.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.config.Tools.CheckConf, []byte(`#!/bin/sh
for arg do path=$arg; done
printf '%s:2: unknown option "secret-from-checker"\n' "$path" >&2
exit 1
`), 0o700); err != nil {
		t.Fatal(err)
	}
	h := bindTestHandler(t, fixture)
	csrf := documentCSRF(t, bindTestGET(h, "/zones", adminToken, false))
	r := formRequest(layouts.DraftPreviewPath, url.Values{
		"csrf": {csrf}, "editor": {"rrsets"}, "name": {"example.test."}, "view": {"internal"}, "class": {"IN"},
		"rrset-row": {"0"}, "rrset-0-owner": {"record"}, "rrset-0-type": {"A"}, "rrset-0-ttl": {"300"}, "rrset-0-rdata": {"192.0.2.65"},
	})
	addFixtureSession(r, adminToken)
	r.Header.Set(datastar.RequestHeader, "true")
	assertBindResponse(t, send(h, r), 200, []string{"named.conf:2", "unknown option", "Failed"}, []string{"secret-from-checker", "Confirm activation"})
}

func TestZoneActivationOutlastsServerWriteTimeout(t *testing.T) {
	fixture := openBindTestFixture(t)
	if err := os.WriteFile(filepath.Join(fixture.dir, "internal.db"), []byte(draftFixtureApex), 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	base := "http://" + server.Listener.Addr().String()
	handler, err := NewHandler(Config{BaseURL: base, BIND: fixture.instance}, sampleSessions, discardEvents, nil)
	if err != nil {
		_ = server.Listener.Close()
		t.Fatal(err)
	}
	server.Config.Handler = handler
	server.Config.WriteTimeout = 100 * time.Millisecond
	server.Start()
	defer server.Close()

	csrf := documentCSRF(t, bindTestGET(handler, "/zones", adminToken, false))
	input := formRequest(layouts.DraftPreviewPath, url.Values{
		"csrf": {csrf}, "editor": {"rrsets"}, "name": {"example.test."}, "view": {"internal"}, "class": {"IN"},
		"rrset-row": {"0"}, "rrset-0-owner": {"www"}, "rrset-0-type": {"A"}, "rrset-0-ttl": {"300"}, "rrset-0-rdata": {"192.0.2.65"},
	})
	addFixtureSession(input, adminToken)
	draft := confirmedZoneDraft(t, send(handler, input))

	// Delay the locked revalidation until the ordinary response deadline passes.
	if err := os.WriteFile(fixture.config.Tools.CheckConf, []byte("#!/bin/sh\n/bin/sleep 0.25\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	values := url.Values{"draft": {draft}, "csrf": {csrf}}
	post, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+layouts.DraftActivatePath, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	addFixtureSession(post, adminToken)
	client := server.Client()
	client.Timeout = 5 * time.Second
	response, err := client.Do(post)
	if err != nil {
		t.Fatalf("read activation result: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	// The fixture has no DNS target, so activation stops before installation.
	if err != nil || response.StatusCode != 422 || !strings.Contains(string(body), "BIND_DNS_TARGETS") {
		t.Fatalf("activation result = %d, %v", response.StatusCode, err)
	}
}
