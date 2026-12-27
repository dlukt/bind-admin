//go:build bindbrowser

package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/miekg/dns"
)

const workflowZone = "browser.test."
const workflowPassword = "valid-test-password"

func TestZoneWorkflowBrowser(t *testing.T) {
	dir := os.Getenv("BIND_FIXTURE_DIR")
	if dir == "" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-browser")
	}
	cfg := workflowBINDConfig(t, dir)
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
	id := bind.ZoneID{View: "internal", Class: "IN", Name: workflowZone}
	grantsJSON, err := json.Marshal(map[core.ID][]access.Object{reader.ID: {{Kind: access.Zones, ID: id.GrantID()}}})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := access.ParseGrants(string(grantsJSON))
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
	chrome.goTo("/zones")
	chrome.click("a[href='/zones/new']")
	chrome.wait(`location.pathname === '/zones/new' && document.readyState === 'complete'`)
	chrome.fill(map[string]string{
		"#zone-form-name": "browser.test", "#zone-form-view": "internal/IN", "#zone-form-master-file": "browser.db",
		"#zone-form-nameserver": "ns.browser.test.", "#zone-form-contact": "hostmaster.browser.test.", "#zone-form-address": "192.0.2.53",
	})
	chrome.eval(`window.workflowNonce = document.scripts[0].nonce`)
	chrome.submit("preview")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return preview?.querySelector('#draft-confirm-title') && preview.textContent.includes('browser.test. · internal · IN')
			&& preview.textContent.includes('masterfile') && preview.textContent.includes('named-checkzone')
			&& preview.textContent.includes('Passed') && location.pathname === '/zones/new'
			&& document.activeElement === preview && document.scripts[0].nonce === window.workflowNonce;
	})()`)
	assertWorkflowDNS(t, workflowZone, dns.TypeSOA, "")
	chrome.submit("activate")
	chrome.activeResult()
	assertWorkflowDNS(t, workflowZone, dns.TypeSOA, " 1 ")
	chrome.click("#bind-draft-preview a[href*='/zones/detail']")
	chrome.wait(`document.querySelector('.bind-rrset-table tbody')?.rows.length === 3 && document.querySelector('.bind-record-search')?.dataset.dsxNavigateActive === 'true'`)
	chrome.fill(map[string]string{"#rrset-query": "soa"})
	chrome.click(".bind-record-search button")
	chrome.wait(`new URLSearchParams(location.search).get('q') === 'soa' && document.querySelector('.bind-rrset-table tbody')?.rows.length === 1`)
	chrome.click(".bind-record-search a")
	chrome.wait(`!new URLSearchParams(location.search).has('q') && document.querySelector('.bind-rrset-table tbody')?.rows.length === 3`)
	chrome.click(`input[name="rrset"][value="A:ns.browser.test."]`)
	chrome.click("#zone-rrset-selection button")
	chrome.wait(`location.pathname === '/zones/records' && !!document.querySelector('#rrset-0-owner') && document.readyState === 'complete'`)
	chrome.click(".bind-add-rrset:nth-of-type(1) summary")
	chrome.click(".bind-add-rrset:nth-of-type(2) summary")
	chrome.click(".bind-add-rrset:nth-of-type(3) summary")
	chrome.fill(map[string]string{
		"#rrset-0-ttl":   "600",
		"#rrset-1-owner": "www",
		"#rrset-2-owner": "notice", "#rrset-2-editor-type": "TXT", "input[name=rrset-2-TXT-text]": "public BIND browser data",
		"#rrset-3-owner": "opaque", "#rrset-3-editor-type": "syntax", "#rrset-3-type": "TYPE65280", "#rrset-3-rdata": `\# 2 AB09`,
	})
	chrome.eval(`document.querySelector('#rrset-1-owner').focus()`)
	chrome.key("Tab", 9)
	chrome.wait(`document.activeElement?.id === 'rrset-1-editor-type'`)
	for range 3 {
		chrome.key("ArrowDown", 40)
	}
	chrome.wait(`document.querySelector('#rrset-1-editor-type').value === 'A'`)
	chrome.key("Tab", 9)
	chrome.key("Tab", 9)
	chrome.wait(`document.activeElement?.name === 'rrset-1-A-ipv4'`)
	chrome.call("Input.insertText", map[string]string{"text": "2001:db8::1"})
	chrome.key("Enter", 13)
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return document.activeElement === preview && preview.textContent.includes('IPv4 address') && !preview.querySelector('input[name=draft]');
	})()`)
	chrome.fill(map[string]string{"input[name=rrset-1-A-ipv4]": "192.0.2.87"})
	chrome.eval(`document.querySelector('.bind-add-rrset [data-rdata-type="A"] > button').focus()`)
	chrome.key("Enter", 13)
	chrome.wait(`document.activeElement?.name === 'rrset-1-A-ipv4' && document.querySelectorAll('input[name=rrset-1-A-ipv4]').length === 2`)
	chrome.submit("preview")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return preview?.querySelector('input[name=draft]') && preview.textContent.includes('192.0.2.87')
			&& /Proposed SOA serial\s+2/.test(preview.textContent)
			&& preview.textContent.includes('[redacted]') && !preview.textContent.includes('public BIND browser data');
	})()`)
	chrome.eval(`window.firstConfirmation = document.querySelector('input[name=draft]').value`)
	chrome.fill(map[string]string{"input[name=rrset-1-A-ipv4]": "192.0.2.88"})
	chrome.wait(`document.querySelector('#draft-confirm-title')?.parentElement.hidden === true
		&& getComputedStyle(document.querySelector('#draft-confirm-title').parentElement).display === 'none'`)
	chrome.fill(map[string]string{"input[name=rrset-1-A-ipv4]": "192.0.2.87"})
	chrome.submit("preview")
	chrome.wait(`(() => {
		const confirmation = document.querySelector('[data-zone-draft-request=activate]');
		return confirmation?.querySelector('input[name=draft]').value !== window.firstConfirmation
			&& confirmation?.querySelector('button').disabled === false && document.activeElement?.id === 'bind-draft-preview';
	})()`)
	chrome.eval(`window.firstConfirmation = document.querySelector('input[name=draft]').value`)
	masterfile := filepath.Join(dir, "zones", "browser.db")
	file, err := os.OpenFile(masterfile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.WriteString("; private-external-comment\n")
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("change masterfile revision: write %v, close %v", err, closeErr)
	}
	chrome.submit("activate")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		const token = preview?.querySelector('input[name=draft]');
		return token && token.value !== window.firstConfirmation && preview.textContent.includes('files or loaded SOA serial changed')
			&& preview.textContent.includes('Passed') && !preview.textContent.includes('private-external-comment');
	})()`)
	assertWorkflowDNS(t, "www."+workflowZone, dns.TypeA, "")
	chrome.submit("activate")
	chrome.activeResult()
	assertWorkflowDNS(t, workflowZone, dns.TypeSOA, " 2 ")
	assertWorkflowDNS(t, "www."+workflowZone, dns.TypeA, "192.0.2.87")
	assertWorkflowDNS(t, "notice."+workflowZone, dns.TypeTXT, "public BIND browser data")
	assertWorkflowDNS(t, "opaque."+workflowZone, 65280, "ab09")
	exerciseMasterSource(t, chrome, detail, masterfile)

	chrome.logout()
	chrome.signIn("reader@example.com")
	chrome.goTo("/zones")
	chrome.wait(`document.querySelector('#bind-zone-results')?.textContent.includes('browser.test.')
		&& !document.querySelector('#bind-zone-results').textContent.includes('example.test')
		&& !document.querySelector('a[href="/zones/new"], a[href="/zones/import"]')`)
	chrome.click("#bind-zone-results table tbody a")
	chrome.wait(`document.querySelector('.bind-rrset-table')?.textContent.includes('public BIND browser data')
		&& !document.querySelector('#zone-rrset-selection, [data-zone-draft-request], a[href^="/zones/source"]')`)
	denied := zonePath("/zones/export", bind.ZoneID{View: "internal", Class: "IN", Name: "example.test."}, "primary")
	chrome.eval(fmt.Sprintf(`(async () => {
		const allowed = await fetch(document.querySelector('#zone-export').href);
		const text = await allowed.text();
		const denied = await fetch(%q);
		window.exportVerified = allowed.ok && allowed.headers.get('Content-Disposition').includes('browser.test.db')
			&& text.includes('192.0.2.87') && text.includes('public BIND browser data')
			&& !text.includes('private-external-comment') && denied.status === 403;
	})()`, denied))
	chrome.wait(`window.exportVerified === true`)
	chrome.goTo(zoneDetailPath(bind.ZoneID{View: "public", Class: "IN", Name: "example.test."}, "primary"))
	chrome.wait(`document.querySelector('h1')?.textContent === 'You do not have permission to access this page or action.'`)
	chrome.goTo("/zones")
	chrome.wait(`!!document.querySelector('#sign-out-form')`)
	chrome.logout()
	chrome.signIn("admin@example.com")
	// Block the enhancement modules to exercise native form navigation as well.
	chrome.call("Network.setBlockedURLs", map[string]any{"urls": []string{"*/assets/js/datastar.js", "*/assets/js/extensions/*"}})
	chrome.goTo(zoneSourcePath(id, "", 0))
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('#zone-master-text')`)
	chrome.eval(`document.querySelector('#zone-master-text').focus()`)
	chrome.key("Tab", 9)
	chrome.wait(`document.activeElement?.type === 'submit' && document.activeElement.form.querySelector('#zone-master-text')`)
	chrome.key("Enter", 13)
	chrome.wait(`location.pathname === '/zones/preview' && document.querySelector('#bind-draft-preview')?.textContent.includes('does not change any files')`)
	chrome.goTo(zonePath("/zones/records", id, "primary") + "&rrset=A%3Ans.browser.test.")
	chrome.wait(`document.readyState === 'complete' && document.querySelector('input[name=rrset-0-A-ipv4]')?.getClientRects().length > 0`)
	chrome.submit("preview")
	chrome.wait(`location.pathname === '/zones/preview' && document.querySelector('#bind-draft-preview')?.textContent.includes('does not change any files')`)
	chrome.goTo(detail)
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('.bind-remove summary')`)
	chrome.click(".bind-remove summary")
	chrome.submit("preview")
	chrome.wait(`location.pathname === '/zones/preview' && document.querySelector('#draft-confirm-title')?.parentElement.textContent.includes('masterfile is kept')`)
	chrome.submit("activate")
	chrome.wait(`location.pathname === '/zones/activate' && !!document.querySelector('[data-activation-outcome=active]')`)
	assertWorkflowDNS(t, workflowZone, dns.TypeSOA, "")
	if bytes, err := os.ReadFile(masterfile); err != nil || !strings.Contains(string(bytes), "private-external-comment") {
		t.Fatalf("removing the zone did not preserve the masterfile: %v", err)
	}
	chrome.goTo("/zones/import")
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('#zone-form-master-file')`)
	chrome.fill(map[string]string{"#zone-form-name": "browser.test", "#zone-form-view": "internal/IN", "#zone-form-master-file": "zones/browser.db"})
	chrome.submit("preview")
	chrome.wait(`location.pathname === '/zones/preview' && document.querySelector('#draft-confirm-title')?.parentElement.textContent.includes('existing masterfile')`)
	chrome.submit("activate")
	chrome.wait(`location.pathname === '/zones/activate' && !!document.querySelector('[data-activation-outcome=active]')`)
	assertWorkflowDNS(t, "www."+workflowZone, dns.TypeA, "192.0.2.87")
}

func exerciseMasterSource(t *testing.T, chrome *zoneBrowser, detail, path string) {
	t.Helper()
	const generate = "$GENERATE 1-2 node$ A 192.0.2.$"
	const generated = "$GENERATE 1-2 node$ A 192.0.2.10$"
	const comment = "private generated comment"
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	original := "\r\n" + string(file) + "\r\n" + generate + " ; " + comment + "\r\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	chrome.goTo(detail + "&q=node1")
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('input[name=rrset]')`)
	chrome.click(`input[name="rrset"][value="A:node1.browser.test."]`)
	chrome.click("#zone-rrset-selection button")
	chrome.wait(`location.pathname === '/zones/records' && !!document.querySelector('input[name=rrset-0-A-ipv4]')`)
	chrome.fill(map[string]string{"input[name=rrset-0-A-ipv4]": "192.0.2.101"})
	chrome.submit("preview")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return document.activeElement === preview && preview.textContent.includes('requires source mode')
			&& !!preview.querySelector('a[href^="/zones/source"][href*="line="]');
	})()`)
	chrome.key("Tab", 9)
	chrome.wait(`document.activeElement?.pathname === '/zones/source'`)
	chrome.key("Enter", 13)
	chrome.wait(fmt.Sprintf(`location.pathname === '/zones/source' && (() => {
		const source = document.querySelector('#zone-master-text')?.value;
		return source?.startsWith('\n') && source.includes(%q) && source.includes('[redacted:')
			&& !source.includes(%q) && !source.includes('public BIND browser data');
	})()`, generate, comment))
	chrome.eval(fmt.Sprintf(`(() => {
		const source = document.querySelector('#zone-master-text');
		window.masterBefore = source.value;
		source.focus();
		const offset = source.value.indexOf(%q);
		source.setSelectionRange(offset, offset + %d);
	})()`, generate, len(generate)))
	chrome.call("Input.insertText", map[string]string{"text": "$GENERATE 1-2 node$ A 999.0.2.$"})
	chrome.key("Tab", 9)
	chrome.wait(`document.activeElement?.form?.querySelector('#zone-master-text') !== null && document.activeElement?.type === 'submit'`)
	chrome.key("Enter", 13)
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return document.activeElement === preview && preview.textContent.includes('problem reading the text masterfile')
			&& /browser\.db:\d+/.test(preview.textContent) && !preview.querySelector('input[name=draft]');
	})()`)
	chrome.eval(fmt.Sprintf(`(() => {
		const source = document.querySelector('#zone-master-text');
		source.value = window.masterBefore.replace(%q, %q);
		source.dispatchEvent(new Event('input', {bubbles:true}));
	})()`, generate, generated))
	chrome.submit("preview")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return document.activeElement === preview && preview.querySelector('input[name=draft]')
			&& /Proposed SOA serial\s+3/.test(preview.textContent) && preview.textContent.includes('named-checkzone')
			&& !preview.textContent.includes('private generated comment');
	})()`)
	assertWorkflowDNS(t, "node1."+workflowZone, dns.TypeA, "")
	chrome.submit("activate")
	chrome.activeResult()
	assertWorkflowDNS(t, workflowZone, dns.TypeSOA, " 3 ")
	assertWorkflowDNS(t, "node1."+workflowZone, dns.TypeA, "192.0.2.101")
	want := strings.Replace(strings.Replace(original, generate, generated, 1), "hostmaster.browser.test. 2 ", "hostmaster.browser.test. 3 ", 1)
	actual, err := os.ReadFile(path)
	if err != nil || string(actual) != want {
		t.Fatalf("source activation changed other file bytes: %v\ngot  %q\nwant %q", err, actual, want)
	}
}

func workflowBINDConfig(t *testing.T, dir string) bind.Config {
	t.Helper()
	env := map[string]string{
		"BIND_NAMED_CONF":        filepath.Join(dir, "named.conf"),
		"BIND_WORK_DIR":          dir,
		"BIND_MANAGED_ZONES_DIR": filepath.Join(dir, "zones"),
		"BIND_READ_ROOTS":        dir,
		"BIND_WRITE_ROOTS":       dir,
		"BIND_ADMIN_STATE_DIR":   t.TempDir(),
		"BIND_RNDC_CONF":         filepath.Join(dir, "rndc.conf"),
		"BIND_RNDC_SERVER":       "127.0.0.1",
		"BIND_RNDC_PORT":         "19530",
		"BIND_STATUS_LOG":        filepath.Join(dir, "named.log"),
		"BIND_DNS_TARGETS":       `[{"view":"internal","address":"127.0.0.1:15353","source":"127.0.0.2"},{"view":"shared","address":"127.0.0.1:15353","source":"127.0.0.3"},{"view":"public","address":"127.0.0.1:15353","source":"127.0.0.1"}]`,
	}
	cfg, err := bind.ConfigFromEnv(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("BIND_TEST_VARIANT") == "isc" {
		cfg.Tools.Named = "/usr/local/sbin/named"
		cfg.Tools.CheckConf = "/usr/local/bin/named-checkconf"
		cfg.Tools.CheckZone = "/usr/local/bin/named-checkzone"
		cfg.Tools.RNDC = "/usr/local/sbin/rndc"
	}
	return cfg
}

func assertWorkflowDNS(t *testing.T, owner string, typ uint16, expected string) {
	t.Helper()
	client := &dns.Client{Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}}}
	query := new(dns.Msg).SetQuestion(owner, typ)
	query.RecursionDesired = false
	answer, _, err := client.ExchangeContext(t.Context(), query, "127.0.0.1:15353")
	if err != nil {
		t.Fatal(err)
	}
	if expected == "" {
		if len(answer.Answer) != 0 {
			t.Fatalf("unexpected answer before confirmation for %s: %v", owner, answer)
		}
		return
	}
	if !answer.Authoritative || len(answer.Answer) != 1 || !strings.Contains(answer.Answer[0].String(), expected) {
		t.Fatalf("DNS for %s %s lacks %q: %v", owner, dns.Type(typ), expected, answer)
	}
}

type zoneBrowser struct {
	t       *testing.T
	ctx     context.Context
	browser *cdpConn
	session string
	base    string
}

func startZoneBrowser(t *testing.T, base string) *zoneBrowser {
	t.Helper()
	chrome := findChrome(t)
	if chrome == "" {
		t.Fatal("Chromium is required in the Trixie browser fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	profile := t.TempDir()
	cmd := exec.CommandContext(ctx, chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
		"--remote-debugging-port=0", "--user-data-dir="+profile, "about:blank")
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+profile, "XDG_CACHE_HOME="+profile)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	})
	wsURL, err := waitDevtools(ctx, stderr)
	if err != nil {
		t.Fatal(err)
	}
	browser, err := dialCDP(ctx, wsURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		_ = browser.call(closeCtx, "Browser.close", nil, nil)
		_ = browser.Close()
	})
	var target struct{ TargetID string }
	if err := browser.call(ctx, "Target.createTarget", map[string]string{"url": "about:blank"}, &target); err != nil {
		t.Fatal(err)
	}
	var attached struct{ SessionID string }
	if err := browser.call(ctx, "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached); err != nil {
		t.Fatal(err)
	}
	page := &zoneBrowser{t: t, ctx: ctx, browser: browser, session: attached.SessionID, base: base}
	page.call("Page.enable", nil)
	page.call("Network.enable", nil)
	page.call("Network.setExtraHTTPHeaders", map[string]any{"headers": map[string]string{"Accept-Language": "en"}})
	page.call("Page.addScriptToEvaluateOnNewDocument", map[string]string{"source": `
		window.workflowCSPFailures = [];
		document.addEventListener('securitypolicyviolation', event => workflowCSPFailures.push(event.violatedDirective));
		window.workflowScriptFailures = [];
		window.addEventListener('error', event => workflowScriptFailures.push(event.message));
		window.addEventListener('unhandledrejection', event => workflowScriptFailures.push(String(event.reason)));
	`})
	return page
}

func (b *zoneBrowser) call(method string, args any) {
	b.t.Helper()
	if err := b.browser.callSession(b.ctx, b.session, method, args, nil); err != nil {
		b.t.Fatal(err)
	}
}

func (b *zoneBrowser) goTo(path string) {
	b.t.Helper()
	b.call("Page.navigate", map[string]string{"url": b.base + path})
}

func (b *zoneBrowser) eval(expression string) {
	b.t.Helper()
	if err := b.browser.eval(b.ctx, b.session, expression); err != nil {
		b.t.Fatal(err)
	}
}

func (b *zoneBrowser) wait(expression string) {
	b.t.Helper()
	if err := b.browser.waitExpr(b.ctx, b.session, "Boolean(("+expression+"))"); err != nil {
		var state string
		_ = b.browser.evalInto(b.ctx, b.session, `location.href + '\n' + JSON.stringify(window.workflowScriptFailures) + '\n' + document.querySelector('main')?.innerText`, &state)
		b.t.Fatalf("%v\nBrowser state:\n%s", err, state)
	}
}

func (b *zoneBrowser) fill(fields map[string]string) {
	b.t.Helper()
	data, err := json.Marshal(fields)
	if err != nil {
		b.t.Fatal(err)
	}
	b.eval(fmt.Sprintf(`Object.entries(%s).forEach(([selector, value]) => {
		const field = document.querySelector(selector);
		field.value = value;
		field.dispatchEvent(new Event('input', {bubbles: true}));
	})`, data))
}

func (b *zoneBrowser) click(selector string) {
	b.t.Helper()
	b.wait(fmt.Sprintf(`!!document.querySelector(%q)`, selector))
	b.eval(fmt.Sprintf(`document.querySelector(%q).click()`, selector))
}

func (b *zoneBrowser) key(key string, code int) {
	b.t.Helper()
	down := map[string]any{"type": "rawKeyDown", "key": key, "windowsVirtualKeyCode": code}
	if key == "Enter" {
		down["type"], down["text"] = "keyDown", "\r"
	}
	b.call("Input.dispatchKeyEvent", down)
	b.call("Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "key": key, "windowsVirtualKeyCode": code})
}

func (b *zoneBrowser) submit(action string) {
	b.t.Helper()
	b.click(fmt.Sprintf(`[data-zone-draft-request=%q] button[type=submit]`, action))
}

func (b *zoneBrowser) signIn(email string) {
	b.t.Helper()
	b.wait(`location.pathname === '/login' && document.readyState === 'complete'`)
	b.fill(map[string]string{"#login-email": email, "#login-password": workflowPassword})
	b.click("form[action='/login'] button[type=submit]")
	b.wait(`location.pathname === '/' && document.readyState === 'complete'`)
}

func (b *zoneBrowser) logout() {
	b.t.Helper()
	b.eval(`document.querySelector('#sign-out-form').requestSubmit()`)
	b.wait(`location.pathname === '/login' && document.readyState === 'complete'`)
}

func (b *zoneBrowser) activeResult() {
	b.t.Helper()
	b.wait(`!!document.querySelector('[data-activation-outcome=active]') && window.workflowCSPFailures.length === 0 && window.workflowScriptFailures.length === 0`)
}
