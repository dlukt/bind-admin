//go:build bindbrowser

package http

import (
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

func TestClassicZonesBrowser(t *testing.T) {
	if os.Getenv("BIND_CLASSIC_TEST") == "" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-classic")
	}
	upstreamDir := t.TempDir()
	upstream := newTransferFixture(t, upstreamDir, 19543, `
options {
	directory ".";
	listen-on port 15473 { 127.0.0.1; };
	listen-on-v6 { none; };
	recursion no;
	dnssec-validation no;
	notify no;
	pid-file "named.pid";
	session-keyfile none;
};
zone "forward.test" { type primary; file "zones/forward.db"; };
zone "stub.test" { type primary; file "zones/stub.db"; };
`)
	writeClassicZone(t, upstreamDir, "forward.db", 7, "192.0.2.7")
	writeClassicZone(t, upstreamDir, "stub.db", 8, "192.0.2.8")
	startTransferNamed(t, upstream, upstreamDir)

	dir := t.TempDir()
	cfg := newTransferFixture(t, dir, 19544, `
options {
	directory ".";
	listen-on port 15474 { 127.0.0.1; };
	listen-on-v6 { none; };
	dnssec-validation no;
	empty-zones-enable no;
	notify no;
	pid-file "named.pid";
	session-keyfile none;
};
view "inside" {
	match-clients { 127.0.0.2; };
	include "zones/classic.conf";
	zone "shared.test" { type primary; file "zones/shared.db"; };
};
view "shared" {
	match-clients { any; };
	recursion no;
	zone "shared.test" { in-view "inside"; };
};
`)
	writeClassicZone(t, dir, "shared.db", 9, "192.0.2.9")
	writeClassicZone(t, dir, "redirect.db", 10, "192.0.2.10")
	writeClassicFile(t, dir, "root.hints", ". 60 IN NS ns.fixture.\nns.fixture. 60 IN A 127.0.0.1\n")
	writeClassicFile(t, dir, "classic.conf", "// keep this include and its comment\n")
	instance := startTransferNamed(t, cfg, dir)
	t.Logf("BIND version: %s", transferTool(t, "", cfg.Tools.Named, "-v"))

	store := openTestAccounts(t)
	server := httptest.NewUnstartedServer(nil)
	var err error
	server.Config.Handler, err = NewHandler(Config{BaseURL: "http://" + server.Listener.Addr().String(), BIND: instance}, store, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()

	chrome := startZoneBrowser(t, server.URL)
	chrome.goTo("/zones")
	chrome.signIn("admin@example.com")
	chrome.goTo("/zones")
	chrome.click("a[href='" + layouts.ClassicZoneCreatePath + "']")
	chrome.wait(`!!document.querySelector('#classic-forwarders')`)
	configPath := filepath.Join(dir, "zones", "classic.conf")

	for _, input := range []struct {
		kind  namedzone.ZoneType
		name  string
		extra map[string]string
	}{
		{namedzone.ZoneForward, "forward.test.", map[string]string{"#classic-forward": "only", "#classic-forwarders": "127.0.0.1:15473"}},
		{namedzone.ZoneStub, "stub.test.", map[string]string{"#classic-primaries": "127.0.0.1:15473"}},
		{namedzone.ZoneStaticStub, "static.test.", map[string]string{"#classic-server-addresses": "127.0.0.1", "#classic-server-names": "ns.outside."}},
		{namedzone.ZoneHint, ".", map[string]string{"#classic-file": "zones/root.hints"}},
		{namedzone.ZoneRedirect, ".", map[string]string{"#classic-file": "zones/redirect.db"}},
		{namedzone.ZoneMirror, ".", map[string]string{"#classic-primaries": "127.0.0.1:15473"}},
	} {
		chrome.goTo(classicCreatePath(input.kind))
		chrome.wait(fmt.Sprintf(`document.readyState === 'complete' && document.querySelector('#classic-kind')?.value === %q`, input.kind))
		fields := input.extra
		fields["#zone-form-view"], fields["#zone-form-config-path"] = "inside/IN", configPath
		if input.kind != namedzone.ZoneHint && input.kind != namedzone.ZoneRedirect {
			fields["#zone-form-name"] = input.name
		}
		chrome.fill(fields)
		applyClassicBrowserDraft(chrome)
		chrome.click("#bind-draft-preview a[href*='/zones/detail']")
		chrome.wait(fmt.Sprintf(`document.readyState === 'complete' && new URLSearchParams(location.search).get('type') === %q
			&& !!document.querySelector('#bind-zone-status a[href*="/zones/classic/edit"]')`, input.kind))
	}

	root := bind.ZoneID{View: "inside", Class: "IN", Name: "."}
	redirect := zoneDetailPath(root, "redirect")
	mirror := zoneDetailPath(root, "mirror")
	chrome.goTo(mirror)
	chrome.wait(`!!document.querySelector('form[action="/zones/transfer/refresh"]') &&
		!document.querySelector('form[action="/zones/transfer/reload"], form[action="/zones/transfer/notify"]')`)
	browserTransfer(chrome, "retransfer", "BIND accepted the retransfer request.")

	stub := bind.ZoneID{View: "inside", Class: "IN", Name: "stub.test."}
	chrome.goTo(zoneDetailPath(stub, "stub"))
	chrome.wait(`!!document.querySelector('form[action="/zones/transfer/refresh"]')`)
	browserTransfer(chrome, "refresh", "BIND accepted the refresh request.")
	waitClassicSerial(t, instance, stub, namedzone.ZoneStub, 8)
	assertClassicDNS(t, "127.0.0.2", "www.forward.test.", true, "192.0.2.7")
	assertClassicDNS(t, "127.0.0.1", "www.shared.test.", false, "192.0.2.9")

	chrome.goTo(redirect)
	chrome.wait(`!!document.querySelector('form[action="/zones/transfer/reload"]') &&
		!document.querySelector('form[action="/zones/transfer/refresh"]')`)
	writeClassicZone(t, dir, "redirect.db", 11, "192.0.2.11")
	path := filepath.Join(dir, "zones", "redirect.db")
	stamp := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	browserTransfer(chrome, "reload", "BIND accepted the reload request.")
	waitClassicSerial(t, instance, root, namedzone.ZoneRedirect, 11)
	chrome.click("a[href*='/zones/classic/edit']")
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('#classic-file')`)
	writeClassicZone(t, dir, "replacement.db", 12, "192.0.2.12")
	chrome.fill(map[string]string{"#classic-file": "zones/replacement.db"})
	applyClassicBrowserDraft(chrome)
	waitClassicSerial(t, instance, root, namedzone.ZoneRedirect, 12)
	chrome.goTo(redirect)
	chrome.click(".bind-remove summary")
	applyClassicBrowserDraft(chrome)
	inventory, err := instance.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	roots := inventory.FindZones(root)
	if len(roots) != 2 || roots[0].Type != namedzone.ZoneHint || roots[1].Type != namedzone.ZoneMirror {
		t.Fatalf("remaining root declarations: %+v", roots)
	}
	if _, err := os.Stat(filepath.Join(dir, "zones", "replacement.db")); err != nil {
		t.Fatalf("redirect removal affected the masterfile: %v", err)
	}

	alias := bind.ZoneID{View: "shared", Class: "IN", Name: "shared.test."}
	chrome.goTo(zonePath(layouts.ZoneRecordsPath, alias, "in-view"))
	chrome.wait(`document.querySelector('main')?.textContent.includes('Zone data comes from view')`)
	chrome.click("main a[href*='/zones/records'][href*='view=inside']")
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('#rrset-editor-help') &&
		new URLSearchParams(location.search).get('view') === 'inside'`)
	contents, err := os.ReadFile(configPath)
	if err != nil || !strings.HasPrefix(string(contents), "// keep this include and its comment\n") {
		t.Fatalf("classic zone edits changed neighboring source: %s (%v)", contents, err)
	}
}

func applyClassicBrowserDraft(chrome *zoneBrowser) {
	chrome.t.Helper()
	chrome.submit("preview")
	chrome.wait(`!!document.querySelector('#draft-confirm-title') &&
		document.querySelector('#bind-draft-preview').textContent.includes('named-checkconf -z')`)
	chrome.submit("activate")
	chrome.activeResult()
}

func writeClassicFile(t *testing.T, dir, path, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "zones", path), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeClassicZone(t *testing.T, dir, path string, serial int, address string) {
	t.Helper()
	writeClassicFile(t, dir, path, fmt.Sprintf(`$TTL 60
@ IN SOA ns hostmaster %d 1h 15m 1w 5m
@ IN NS ns
ns IN A 127.0.0.1
www IN A %s
`, serial, address))
}

func assertClassicDNS(t *testing.T, source, name string, recurse bool, want string) {
	t.Helper()
	client := &dns.Client{Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}}}
	msg := new(dns.Msg).SetQuestion(name, dns.TypeA)
	msg.RecursionDesired = recurse
	answer, _, err := client.ExchangeContext(t.Context(), msg, "127.0.0.1:15474")
	if err != nil || len(answer.Answer) != 1 || !strings.Contains(answer.Answer[0].String(), want) {
		t.Fatalf("DNS answer for %s from %s = %v, %v", name, source, answer, err)
	}
}

func waitClassicSerial(t *testing.T, instance *bind.Instance, id bind.ZoneID, kind namedzone.ZoneType, want uint32) {
	t.Helper()
	zone := bind.Zone{ID: id, Zone: namedzone.Zone{Type: kind}}
	var status bind.ZoneStatus
	var err error
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		status, err = instance.ZoneStatus(t.Context(), zone)
		if err == nil && status.Serial == want {
			return
		}
	}
	t.Fatalf("expected SOA serial %d for %v %s, got %+v (%v)", want, id, kind, status, err)
}
