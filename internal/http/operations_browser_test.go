//go:build bindbrowser

package http

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/accounts"
)

func TestOperationsBrowser(t *testing.T) {
	dir := os.Getenv("BIND_FIXTURE_DIR")
	if dir == "" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-browser")
	}
	instance := openBindTestInstance(t, workflowBINDConfig(t, dir))
	store := openTestAccounts(t)
	admin, err := store.Login(t.Context(), core.LoginCommand{Email: "admin@example.com", Password: workflowPassword})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser(t.Context(), admin.User.ID, accounts.NewUser{
		Email: "reader@example.com", Username: "reader", Password: workflowPassword, Role: core.RoleUser,
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	server.Config.Handler, err = NewHandler(Config{BaseURL: "http://" + server.Listener.Addr().String(), BIND: instance}, store, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()
	browser := startZoneBrowser(t, server.URL)
	browser.goTo("/operations")
	browser.signIn("admin@example.com")
	browser.goTo("/operations")
	browser.wait(`document.readyState === 'complete' && document.querySelectorAll('form[data-bind-operation]').length === 7`)
	browser.eval(`window.operationsNonce = document.querySelector('script[src="/assets/js/datastar.js"]').nonce`)
	browser.click(`form[action='/operations/check'] button`)
	browser.wait(`document.activeElement?.id === 'bind-operation-result' && document.activeElement.textContent.includes('named-checkconf -z') && document.activeElement.textContent.includes('The configuration and test loads passed.')`)
	browser.eval(`document.querySelector('form[action="/operations/reconfigure"]').closest('details').open = true`)
	browser.click(`form[action='/operations/reconfigure'] button`)
	browser.wait(`document.querySelector('#bind-operation-result')?.textContent.includes('BIND finished reconfiguring.')`)
	browser.eval(`document.querySelector('form[action="/operations/reload"]').closest('details').open = true`)
	browser.fill(map[string]string{`form[action='/operations/reload'] [name=zone]`: "internal/IN/example.test."})
	browser.click(`form[action='/operations/reload'] button`)
	browser.wait(`(() => {
		const result = document.querySelector('#bind-operation-result');
		return result?.textContent.includes('example.test. · internal · IN') && /Loaded SOA serial\s*1/.test(result.textContent);
	})()`)
	browser.eval(`document.querySelector('form[action="/operations/cache/flushtree"]').closest('details').open = true`)
	browser.fill(map[string]string{
		`form[action='/operations/cache/flushtree'] [name=view]`: "internal",
		`form[action='/operations/cache/flushtree'] [name=name]`: "example.test",
	})
	browser.click(`form[action='/operations/cache/flushtree'] button`)
	browser.wait(`document.querySelector('#bind-operation-result')?.textContent.includes('BIND completed the cache operation.')`)
	browser.fill(map[string]string{
		`form[action='/operations/dns'] [name=view-class]`: "internal/IN",
		`form[action='/operations/dns'] [name=name]`:       "www.example.test",
	})
	browser.click(`form[action='/operations/dns'] button`)
	browser.wait(`(() => {
		const result = document.querySelector('#bind-operation-result');
		return document.activeElement === result && result.textContent.includes('127.0.0.2 → 127.0.0.1:15353')
			&& result.textContent.includes('NOERROR') && result.textContent.includes('192.0.2.10');
	})()`)
	browser.fill(map[string]string{`form[action='/operations/dns'] [name=name]`: "missing.example.test"})
	browser.click(`form[action='/operations/dns'] button`)
	browser.wait(`document.querySelector('#bind-operation-result')?.textContent.includes('NXDOMAIN')`)
	browser.wait(`location.pathname === '/operations' && window.operationsNonce !== ''
		&& !document.documentElement.hasAttribute('data-nonce')
		&& document.querySelector('script[src="/assets/js/datastar.js"]').nonce === window.operationsNonce
		&& window.workflowCSPFailures.length === 0 && window.workflowScriptFailures.length === 0`)

	settings := filepath.Join(dir, "conf", "internal-zones.conf")
	original, err := os.ReadFile(settings)
	if err != nil {
		t.Fatal(err)
	}
	broken := append(append([]byte(nil), original...), []byte("browser-private-option yes;\n")...)
	if err := os.WriteFile(settings, broken, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(settings, original, 0o600); err != nil {
			t.Error(err)
		}
	})
	browser.call("Emulation.setScriptExecutionDisabled", map[string]any{"value": true})
	browser.goTo("/operations")
	browser.wait(`document.readyState === 'complete' && !!document.querySelector('form[action="/operations/check"]')`)
	browser.click(`form[action='/operations/check'] button`)
	browser.wait(`(() => {
		const result = document.querySelector('#bind-operation-result');
		return location.pathname === '/operations/check' && document.readyState === 'complete'
			&& result?.textContent.includes('The BIND checks failed.') && /internal-zones\.conf:\d+/.test(result.textContent)
			&& !result.textContent.includes('browser-private-option');
	})()`)
	browser.call("Emulation.setScriptExecutionDisabled", map[string]any{"value": false})
	browser.goTo("/operations")
	browser.wait(`document.readyState === 'complete' && !!document.querySelector('#sign-out-form')`)
	browser.logout()
	browser.signIn("reader@example.com")
	browser.goTo("/operations")
	browser.wait(`document.readyState === 'complete' && !document.querySelector('form[data-bind-operation]') && !!document.querySelector('#bind-service-title')`)
}
