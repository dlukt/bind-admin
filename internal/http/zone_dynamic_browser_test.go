//go:build bindbrowser

package http

import (
	"encoding/json"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/miekg/dns"
)

func TestDynamicZoneWorkflowBrowser(t *testing.T) {
	dir := os.Getenv("BIND_FIXTURE_DIR")
	if dir == "" || os.Getenv("BIND_DYNAMIC_TEST") != "1" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-browser")
	}
	cfg := workflowBINDConfig(t, dir)
	cfg.MainConfig = filepath.Join(dir, "dynamic/named.conf")
	cfg.RNDC.Port = 19540
	cfg.DNSTargets = []bind.DNSViewTarget{
		{View: "internal", Address: netip.MustParseAddrPort("127.0.0.1:15354"), Source: netip.MustParseAddr("127.0.0.2")},
	}
	id := bind.ZoneID{View: "internal", Class: "IN", Name: "dynamic.test."}
	cfg.DNSUpdateKeys = []bind.DNSUpdateKey{{View: id.View, Zone: id.Name, Key: "dynamic-admin"}}
	instance := openBindTestInstance(t, cfg)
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
	raw, err := json.Marshal(map[core.ID][]access.Object{reader.ID: {{Kind: access.Zones, ID: id.GrantID()}}})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := access.ParseGrants(string(raw))
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewUnstartedServer(nil)
	server.Config.Handler, err = NewHandler(Config{BaseURL: "http://" + server.Listener.Addr().String(), BIND: instance, ReadGrants: grants}, store, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()

	chrome := startZoneBrowser(t, server.URL)
	detail := zoneDetailPath(id, "primary")
	chrome.goTo("/zones")
	chrome.signIn("admin@example.com")
	chrome.goTo(detail)
	chrome.wait(`document.querySelector('.bind-rrset-table')?.textContent.includes('192.0.2.53')
		&& !document.querySelector('input[value="SOA:dynamic.test."]')
		&& !document.querySelector('a[href^="/zones/source"]')`)
	chrome.click(`input[name="rrset"][value="A:ns.dynamic.test."]`)
	chrome.click("#zone-rrset-selection button")
	chrome.wait(`location.pathname === '/zones/records' && !!document.querySelector('input[name=rrset-0-A-ipv4]')`)
	chrome.fill(map[string]string{"input[name=rrset-0-A-ipv4]": "192.0.2.54"})
	chrome.eval(`window.dynamicNonce = document.scripts[0].nonce`)
	chrome.submit("preview")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return preview?.querySelector('input[name=draft]') && preview.textContent.includes('DNS UPDATE')
			&& preview.textContent.includes('dynamic.test. · internal · IN')
			&& preview.textContent.includes('192.0.2.54') && !preview.textContent.includes('dynamic-admin')
			&& document.activeElement === preview && document.scripts[0].nonce === window.dynamicNonce;
	})()`)
	assertDynamicBrowserAnswer(t, "192.0.2.53")
	chrome.eval(`(() => {
		const form = document.querySelector('form[data-zone-draft-request=activate]');
		const body = new URLSearchParams(new FormData(form));
		body.set('csrf', 'invalid');
		fetch(form.action, {method: 'POST', body}).then(r => { window.dynamicCSRFStatus = r.status });
	})()`)
	chrome.wait(`window.dynamicCSRFStatus === 403`)
	chrome.eval(`(() => {
		const form = document.querySelector('form[data-zone-draft-request=activate]');
		const body = new URLSearchParams(new FormData(form));
		body.set('view', 'public');
		fetch(form.action, {method: 'POST', body}).then(r => { window.dynamicTargetStatus = r.status });
	})()`)
	chrome.wait(`window.dynamicTargetStatus === 400`)
	assertDynamicBrowserAnswer(t, "192.0.2.53")
	chrome.submit("activate")
	chrome.wait(`document.querySelector('[data-dns-update-verified]')?.textContent.includes('dynamic.test. · internal · IN')
		&& document.activeElement?.id === 'bind-draft-preview'`)
	assertDynamicBrowserAnswer(t, "192.0.2.54")

	readerChrome := startZoneBrowser(t, server.URL)
	readerChrome.goTo("/zones")
	readerChrome.signIn("reader@example.com")
	readerChrome.goTo(detail)
	readerChrome.wait(`document.querySelector('.bind-rrset-table')?.textContent.includes('192.0.2.54')
		&& !document.querySelector('#zone-rrset-selection')`)
}

func assertDynamicBrowserAnswer(t *testing.T, want string) {
	t.Helper()
	client := &dns.Client{Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}}}
	query := new(dns.Msg).SetQuestion("ns.dynamic.test.", dns.TypeA)
	query.RecursionDesired = false
	answer, _, err := client.ExchangeContext(t.Context(), query, "127.0.0.1:15354")
	if err != nil || !answer.Authoritative || len(answer.Answer) != 1 || answer.Answer[0].(*dns.A).A.String() != want {
		t.Fatalf("live dynamic DNS answer = %v, %v, want %s", answer, err, want)
	}
}
