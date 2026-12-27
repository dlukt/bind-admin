//go:build bindbrowser

package http

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/bind"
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
view "internal" {
  match-clients { 127.0.0.2; };
  zone "browser-dnssec.test" { type primary; file "zones/internal.db"; };
};
view "shared" {
  match-clients { 127.0.0.3; };
  zone "browser-dnssec.test" { in-view "internal"; };
};
view "public" {
  zone "browser-dnssec.test" { type primary; file "zones/public.db"; };
};
`)
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "browser-dnssec.test."}
	public := bind.ZoneID{View: "public", Class: id.Class, Name: id.Name}
	alias := bind.ZoneID{View: "shared", Class: id.Class, Name: id.Name}
	cfg.DNSTargets = []bind.DNSViewTarget{
		{View: id.View, Address: netip.MustParseAddrPort("127.0.0.1:15489"), Source: netip.MustParseAddr("127.0.0.2")},
	}
	writeClassicZone(t, dir, "internal.db", 7, "192.0.2.7")
	writeClassicZone(t, dir, "public.db", 11, "192.0.2.11")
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
	server.Config.Handler, err = NewHandler(Config{
		BaseURL: "http://" + server.Listener.Addr().String(), BIND: instance, ReadGrants: grants,
	}, store, discardEvents, nil)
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
	openSetting(bind.ConfigDNSSECPolicyScope, "", "", "dnssec-policy")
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
	chrome.click("form[action='/zones/detail'] button")
	chrome.wait(`document.querySelector('#zone-ds-export') && window.workflowCSPFailures.length === 0 && window.workflowScriptFailures.length === 0`)

	chrome.goTo(zoneDetailPath(alias, "in-view"))
	chrome.wait(`document.querySelector('#bind-zone-status')?.textContent.includes('Zone data comes from view') &&
		document.querySelector('#zone-ds-export')`)

	chrome.logout()
	chrome.signIn("reader@example.com")
	chrome.goTo(detail)
	chrome.wait(`document.querySelector('#zone-ds-export') && document.querySelector('#bind-zone-status')?.textContent.includes('Active policy')`)
	chrome.eval(fmt.Sprintf(`(async () => {
		const exported = await fetch(document.querySelector('#zone-ds-export').href);
		const body = await exported.text();
		const hidden = await fetch(%q);
		const settings = await fetch(%q);
		window.dnssecReaderVerified = exported.ok && exported.headers.get('Content-Disposition').includes('browser-dnssec.test.ds')
			&& exported.headers.get('Cache-Control').includes('no-store') && /^browser-dnssec\.test\. IN DS \d+ 13 2 [a-fA-F0-9]{64}\s*$/.test(body)
			&& hidden.status === 403 && settings.status === 403;
	})()`, zonePath(layouts.ZoneDSExportPath, public, "primary"), anchorSettings))
	chrome.wait(`window.dnssecReaderVerified === true`)
}
