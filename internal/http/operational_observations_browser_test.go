//go:build bindbrowser

package http

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/accounts"
)

func TestOperationalObservationsBrowser(t *testing.T) {
	dir := os.Getenv("BIND_FIXTURE_DIR")
	if dir == "" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-browser")
	}
	cfg := workflowBINDConfig(t, dir)
	cfg.StatusLog = filepath.Join(dir, "observations.log")
	writeOperationsTestFile(t, cfg.StatusLog,
		"2026-12-26T14:00:00Z zoneload: error: zone example.test/IN/internal: loading from master file "+bindTestSecret+" failed: file not found\n")
	instance := openBindTestInstance(t, cfg)
	original, err := os.ReadFile(cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.WriteFile(cfg.MainConfig, original, 0o600); err != nil {
			t.Error(err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := instance.Reconfigure(ctx); err != nil {
			t.Error(err)
		}
	})
	// Give this fixture the first eligible listener even when the settings
	// browser test has already configured another channel.
	writeOperationsTestFile(t, cfg.MainConfig, `
logging { channel live_file { file "named.log"; severity info; }; };
statistics-channels { inet 127.0.0.1 port 18086 allow { 127.0.0.1; }; };
`+string(original))
	if _, err := instance.Reconfigure(t.Context()); err != nil {
		t.Fatal(err)
	}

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
	browser.wait(`(() => {
		const logs = document.querySelector('[aria-labelledby="bind-operation-logs"]');
		const stats = document.querySelector('[aria-labelledby="bind-operation-statistics"]');
		return document.readyState === 'complete' && logs?.textContent.includes('The master file is missing')
			&& logs.textContent.includes('named.log')
			&& stats?.textContent.includes('127.0.0.1:18086') && stats.textContent.includes('QUERY');
	})()`)
	browser.click(`[aria-labelledby="bind-operation-logs"] details:nth-of-type(2) summary`)
	browser.wait(`document.querySelector('[aria-labelledby="bind-operation-logs"]').innerText.includes('BIND loaded the zone.')`)
	browser.eval(`window.observationsNonce = document.querySelector('script[src="/assets/js/datastar.js"]').nonce`)
	appendOperationsTestFile(t, cfg.StatusLog,
		"2026-12-26T15:00:00Z xfer-in: info: zone example.test/IN/internal: transferred serial 678943: TSIG '"+bindTestSecret+"'\n")
	browser.click(`.bind-heading form[action='/operations'] button`)
	browser.wait(`(() => {
		const logs = document.querySelector('[aria-labelledby="bind-operation-logs"]');
		return logs?.textContent.includes('678943') && logs.textContent.includes('BIND received the zone transfer.')
			&& !logs.textContent.includes('sensitive-BIND-fixture-value') && window.observationsNonce !== ''
			&& document.querySelector('script[src="/assets/js/datastar.js"]').nonce === window.observationsNonce
			&& window.workflowCSPFailures.length === 0 && window.workflowScriptFailures.length === 0;
	})()`)

	browser.goTo("/")
	browser.wait(`document.querySelector('[aria-labelledby="bind-load-errors-title"]')?.textContent.includes('The master file is missing')`)
	appendOperationsTestFile(t, cfg.StatusLog,
		"2026-12-26T15:01:00Z zoneload: error: zone example.test/IN/internal: loading from master file "+bindTestSecret+" failed: syntax error\n")
	browser.click(`.bind-heading form[action='/'] button`)
	browser.wait(`(() => {
		const errors = document.querySelector('[aria-labelledby="bind-load-errors-title"]');
		return errors?.textContent.includes('BIND reported a syntax error in the zone data.')
			&& !errors.textContent.includes('The master file is missing');
	})()`)
	browser.logout()
	browser.signIn("reader@example.com")
	browser.goTo("/operations")
	browser.wait(`document.readyState === 'complete' && document.querySelector('#bind-service-title')
		&& !document.querySelector('#bind-operation-logs') && !document.querySelector('#bind-operation-statistics')`)
}
