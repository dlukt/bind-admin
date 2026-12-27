//go:build bindbrowser

package http

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/namedzone"
)

func TestDNSSECZonesBrowser(t *testing.T) {
	if os.Getenv("BIND_DNSSEC_TEST") == "" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-dnssec")
	}
	dir := t.TempDir()
	cfg := newTransferFixture(t, dir, 19559, `
options {
  directory ".";
  listen-on port 15489 { 127.0.0.1; };
  listen-on-v6 { none; };
  dnssec-validation auto;
  recursion no;
  notify no;
  pid-file "named.pid";
  session-keyfile none;
};
dnssec-policy "manual-browser-policy" {
  manual-mode yes;
  keys { csk lifetime unlimited algorithm ecdsap256sha256; };
};
view "internal dns" {
  match-clients { 127.0.0.2; };
  zone "browser-dnssec.test" { type primary; file "zones/internal.db"; };
};
view "shared" {
  match-clients { 127.0.0.3; };
  zone "browser-dnssec.test" { in-view "internal dns"; };
};
view "public" {
  zone "browser-dnssec.test" { type primary; file "zones/public.db"; };
  zone "manual-dnssec.test" { type primary; file "zones/manual.db"; dnssec-policy "manual-browser-policy"; };
};
`)
	id := bind.ZoneID{View: "internal dns", Class: "IN", Name: "browser-dnssec.test."}
	public := bind.ZoneID{View: "public", Class: id.Class, Name: id.Name}
	manual := bind.ZoneID{View: "public", Class: id.Class, Name: "manual-dnssec.test."}
	alias := bind.ZoneID{View: "shared", Class: id.Class, Name: id.Name}
	cfg.DNSTargets = []bind.DNSViewTarget{
		{View: id.View, Address: netip.MustParseAddrPort("127.0.0.1:15489"), Source: netip.MustParseAddr("127.0.0.2")},
	}
	writeClassicZone(t, dir, "internal.db", 7, "192.0.2.7")
	writeClassicZone(t, dir, "public.db", 11, "192.0.2.11")
	writeClassicZone(t, dir, "manual.db", 13, "192.0.2.13")
	instance := startTransferNamed(t, cfg, dir)
	t.Logf("BIND version: %s", transferTool(t, "", cfg.Tools.Named, "-v"))

	store := openTestAccounts(t)
	admin, err := store.Login(t.Context(), core.LoginCommand{Email: "admin@example.com", Password: workflowPassword})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.CreateUser(t.Context(), admin.User.ID, accounts.NewUser{
		Email: "reader@example.com", Username: "reader", Password: workflowPassword, Role: core.RoleUser,
	})
	if err != nil {
		t.Fatal(err)
	}
	grantJSON, err := json.Marshal(map[core.ID][]access.Object{reader.ID: {{Kind: access.Zones, ID: id.GrantID()}}})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := access.ParseGrants(string(grantJSON))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	var mu sync.Mutex
	var events []journal.Event
	server.Config.Handler, err = NewHandler(Config{
		BaseURL: "http://" + server.Listener.Addr().String(), BIND: instance, ReadGrants: grants,
	}, store, func(_ context.Context, event journal.Event) {
		mu.Lock()
		defer mu.Unlock()
		events = append(events, event)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()

	chrome := startZoneBrowser(t, server.URL)
	chrome.goTo("/configuration")
	chrome.signIn("admin@example.com")
	openSetting := func(kind, name, view, directive string) string {
		t.Helper()
		path, _, _ := serviceSettingURL(t, instance, kind, name, view, directive)
		chrome.goTo(path)
		chrome.wait(`document.readyState === 'complete' && !!document.querySelector('[data-zone-draft-request=preview]')`)
		return path
	}
	settings, err := instance.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i, scope := range settings.Scopes {
		if scope.Kind == bind.ConfigDNSSECPolicyScope {
			// The final row adds a policy alongside the preconfigured manual policy.
			chrome.goTo(layouts.ConfigurationSettingsURL(i, len(scope.Settings)-1))
			break
		}
	}
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('[data-zone-draft-request=preview]')`)
	chrome.eval(`window.dnssecNonce = document.scripts[0].nonce`)
	chrome.fill(map[string]string{
		"#configuration-setting-name":    "browser-policy",
		"#configuration-setting-entries": "unsupported-t43-option yes;",
	})
	chrome.submit("preview")
	chrome.wait(`document.querySelector('#bind-draft-preview')?.textContent.includes('Failed')
		&& !document.querySelector('input[name=draft]')`)
	chrome.fill(map[string]string{
		"#configuration-setting-entries": "dnskey-ttl 300; keys { csk lifetime unlimited algorithm ecdsap256sha256; };",
	})
	applyClassicBrowserDraft(chrome)
	chrome.wait(`document.scripts[0].nonce === window.dnssecNonce`)

	anchorSettings := openSetting(bind.ConfigTrustAnchorsScope, "", "", "trust-anchors")
	chrome.fill(map[string]string{
		"#configuration-setting-entries": `"anchor.test." static-ds 12460 13 2 "8C33DE893BF4F4EC0A680FD69F7B4806F56837B04A0D75FBDE4942464D49B7DB";`,
	})
	applyClassicBrowserDraft(chrome)

	openSetting(bind.ConfigZoneScope, "browser-dnssec.test", id.View, "dnssec-policy")
	chrome.fill(map[string]string{"#configuration-setting-value": "browser-policy"})
	applyClassicBrowserDraft(chrome)
	zone := bind.Zone{ID: id, Zone: namedzone.Zone{Type: namedzone.ZonePrimary}}
	var live bind.ZoneStatus
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		live, err = instance.ZoneStatus(t.Context(), zone)
		if err == nil && live.Signed && live.SignedSerial != nil {
			break
		}
	}
	if err != nil || !live.Signed || live.SignedSerial == nil {
		t.Fatalf("BIND did not begin inline signing: %+v, %v", live, err)
	}
	detail := zoneDetailPath(id, "primary")
	chrome.goTo(detail)
	chrome.wait(`(() => {
		const status = document.querySelector('#bind-zone-status');
		return status?.textContent.includes('Unsigned SOA serial') && status.textContent.includes('Signed SOA serial')
			&& status.textContent.includes('browser-policy') && status.textContent.includes('ECDSAP256SHA256')
			&& status.textContent.includes('CSK') && status.querySelector('#zone-ds-export');
	})()`)
	chrome.eval(`window.keyOperationNonce = document.scripts[0].nonce`)
	chrome.click("form[action='/zones/detail'] button")
	chrome.wait(`performance.getEntriesByType('resource').some(entry => entry.initiatorType === 'fetch' && entry.name.includes('/zones/detail?'))
		&& document.querySelector('#zone-ds-export') && document.scripts[0].nonce === window.keyOperationNonce
		&& window.workflowCSPFailures.length === 0 && window.workflowScriptFailures.length === 0`)

	checkedFiles := []string{cfg.MainConfig, filepath.Join(dir, "zones", "internal.db"), filepath.Join(dir, "zones", "public.db")}
	before := make(map[string][]byte)
	for _, path := range checkedFiles {
		before[path], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	keys, err := instance.DNSSECKeyStatus(t.Context(), zone)
	if err != nil || len(keys.Keys) != 1 || keys.Keys[0].DSState != "hidden" {
		t.Fatalf("expected the new delegation key to await DS publication: %+v, %v", keys, err)
	}
	key := keys.Keys[0].ID().String()
	publishForm := fmt.Sprintf(`form[action="%s%s"]`, layouts.ZoneDNSSECOperationPath, bind.DNSSECDSPublished)
	chrome.wait(fmt.Sprintf(`document.querySelector(%q)?.closest('details')?.open === false`, publishForm))
	chrome.eval(fmt.Sprintf(`(async () => {
		const form = document.querySelector(%q);
		const body = new URLSearchParams(new FormData(form));
		body.set('key', %q);
		body.set('confirm', 'yes');
		body.set('view', 'public');
		const unsigned = await fetch(form.action, {method: 'POST', body});
		body.set('view', 'shared');
		body.set('type', 'in-view');
		const shared = await fetch(form.action, {method: 'POST', body});
		body.set('view', %q);
		body.set('type', 'primary');
		body.delete('key');
		const automatic = await fetch(%q, {method: 'POST', body});
		window.dnssecPrerequisitesVerified = unsigned.status === 422 && (await unsigned.text()).includes('no active DNSSEC policy')
			&& shared.status === 422 && automatic.status === 422 && (await automatic.text()).includes('requires manual-mode');
	})()`, publishForm, key, id.View, layouts.ZoneDNSSECOperationPath+string(bind.DNSSECStep)))
	chrome.wait(`window.dnssecPrerequisitesVerified === true`)
	confirmDNSSECInBrowser(chrome, bind.DNSSECDSPublished, id, key, "independently verifying")
	chrome.wait(`document.querySelector('[aria-labelledby=zone-dnssec-title] table')?.textContent.includes('Propagating')
		&& !document.querySelector('#dnssec-key-ds-published')`)
	keys, err = instance.DNSSECKeyStatus(t.Context(), zone)
	if err != nil || len(keys.Keys) != 1 || keys.Keys[0].DSState != "rumoured" {
		t.Fatalf("BIND did not observe the selected key's DS publication: %+v, %v", keys, err)
	}
	confirmDNSSECInBrowser(chrome, bind.DNSSECRollover, id, key, "overriding the selected key’s lifetime")
	chrome.wait(`document.querySelector('[aria-labelledby=zone-dnssec-title] table')?.textContent.includes('Scheduled for')
		|| document.querySelector('[aria-labelledby=zone-dnssec-title] table')?.textContent.includes('Retirement')`)
	confirmDNSSECInBrowser(chrome, bind.DNSSECLoadKeys, id, "", "rereads its key inventory")

	chrome.goTo(zoneDetailPath(manual, "primary"))
	chrome.wait(`document.querySelector('[aria-labelledby=zone-dnssec-title]')?.textContent.includes('BIND reports no keys')`)
	confirmDNSSECInBrowser(chrome, bind.DNSSECStep, manual, "", "Review the blocked changes")
	chrome.wait(`document.querySelector('[aria-labelledby=zone-dnssec-title] table')?.textContent.includes('ECDSAP256SHA256')`)
	for _, path := range checkedFiles {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, before[path]) {
			t.Fatalf("DNSSEC operations altered application-managed file %s: %v", path, err)
		}
	}
	mu.Lock()
	logged := slices.Clone(events)
	mu.Unlock()
	for _, want := range []struct {
		action journal.Action
		zone   bind.ZoneID
		result journal.Result
	}{
		{journal.DNSSECDSPublished, public, journal.Failed},
		{journal.DNSSECDSPublished, alias, journal.Failed},
		{journal.DNSSECStep, id, journal.Failed},
		{journal.DNSSECDSPublished, id, journal.Succeeded},
		{journal.DNSSECRollover, id, journal.Succeeded},
		{journal.DNSSECLoadKeys, id, journal.Succeeded},
		{journal.DNSSECStep, manual, journal.Succeeded},
	} {
		if !slices.ContainsFunc(logged, func(event journal.Event) bool {
			return event.Actor == admin.User.ID && event.Target == (access.Object{Kind: access.Zones, ID: want.zone.GrantID()}) &&
				event.Action == want.action && event.Result == want.result && !event.Time.IsZero()
		}) {
			t.Errorf("missing journal event for %s on %s with result %s", want.action, want.zone.GrantID(), want.result)
		}
	}

	chrome.goTo(zoneDetailPath(alias, "in-view"))
	chrome.wait(`document.querySelector('#bind-zone-status')?.textContent.includes('Zone data comes from view') &&
		document.querySelector('#zone-ds-export') && !document.querySelector('form[action^="/zones/dnssec/"]')`)

	chrome.logout()
	chrome.signIn("reader@example.com")
	chrome.goTo(detail)
	chrome.wait(`document.querySelector('#zone-ds-export') && document.querySelector('#bind-zone-status')?.textContent.includes('Active policy')
		&& !document.querySelector('form[action^="/zones/dnssec/"]')`)
	chrome.eval(fmt.Sprintf(`(async () => {
		const exported = await fetch(document.querySelector('#zone-ds-export').href);
		const body = await exported.text();
		const records = body.trim().split('\n').map(line => /^browser-dnssec\.test\. IN DS (\d+) 13 2 [a-fA-F0-9]{64}$/.exec(line));
		const hidden = await fetch(%q);
		const settings = await fetch(%q);
		window.dnssecReaderVerified = exported.ok && exported.headers.get('Content-Disposition').includes('browser-dnssec.test.ds')
			&& exported.headers.get('Cache-Control').includes('no-store') && records.every(Boolean)
			&& records.some(record => record?.[1] === %q)
			&& hidden.status === 403 && settings.status === 403;
	})()`, zonePath(layouts.ZoneDSExportPath, public, "primary"), anchorSettings, fmt.Sprint(keys.Keys[0].Tag)))
	chrome.wait(`window.dnssecReaderVerified === true`)
}

func confirmDNSSECInBrowser(chrome *zoneBrowser, operation bind.DNSSECOperation, zone bind.ZoneID, key, effect string) {
	chrome.t.Helper()
	selector := fmt.Sprintf(`form[action="%s%s"]`, layouts.ZoneDNSSECOperationPath, operation)
	summary := `details:has(` + selector + `) summary`
	chrome.click(summary)
	chrome.wait(fmt.Sprintf(`(() => {
		const form = document.querySelector(%q);
		return form?.closest('details')?.open && form.innerText.includes(%q) && form.innerText.includes(%q)
			&& form.innerText.includes(%q);
	})()`, selector, zone.Name, zone.View, effect))
	if key != "" {
		chrome.fill(map[string]string{selector + " select": key})
	}
	var nonce string
	if err := chrome.browser.evalInto(chrome.ctx, chrome.session, `document.scripts[0].nonce`, &nonce); err != nil {
		chrome.t.Fatal(err)
	}
	chrome.click(selector + " button[type=submit]")
	chrome.wait(fmt.Sprintf(`document.readyState === 'complete' && document.querySelector('h1')?.textContent === %q
		&& document.querySelector('main')?.textContent.includes('BIND accepted the key operation')
		&& document.scripts[0].nonce !== %q && window.workflowCSPFailures.length === 0 && window.workflowScriptFailures.length === 0`, zone.Name, nonce))
}
