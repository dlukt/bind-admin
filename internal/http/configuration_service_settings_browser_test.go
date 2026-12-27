//go:build bindbrowser

package http

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlukt/bind-admin/internal/bind"
)

func TestConfigurationServiceSettingsBrowser(t *testing.T) {
	dir := os.Getenv("BIND_FIXTURE_DIR")
	if dir == "" {
		t.Skip("run with the isolated BIND and Chromium fixture through make test-bind-browser")
	}
	cfg := workflowBINDConfig(t, dir)
	if os.Getenv("BIND_TEST_VARIANT") == "isc" {
		cfg.Tools.Named = "/usr/local/sbin/named"
		cfg.Tools.CheckConf = "/usr/local/bin/named-checkconf"
		cfg.Tools.CheckZone = "/usr/local/bin/named-checkzone"
		cfg.Tools.RNDC = "/usr/local/sbin/rndc"
	}
	instance := openBindTestInstance(t, cfg)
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
	chrome.goTo("/configuration")
	chrome.signIn("admin@example.com")
	openSetting := func(kind, name, view, directive string) {
		t.Helper()
		path, _, _ := serviceSettingURL(t, instance, kind, name, view, directive)
		chrome.goTo(path)
		chrome.wait(`document.readyState === 'complete' && !!document.querySelector('[data-zone-draft-request=preview]')`)
	}
	const badSecret = "BROWSER-PROTECTED-INVALID-TSIG"
	const goodSecret = "aXNvbGF0ZWQtYnJvd3Nlci10c2lnLWtleQ=="
	key := filepath.Join(dir, "browser-update.conf")
	writeKey := func(secret string) {
		t.Helper()
		data := []byte(fmt.Sprintf(`key "browser-update." { algorithm hmac-sha256; secret %q; };`, secret))
		if err := os.WriteFile(key, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeKey(badSecret)
	openSetting(bind.ConfigTSIGScope, "", "", "key")
	chrome.eval(`window.servicesNonce = document.scripts[0].nonce`)
	chrome.fill(map[string]string{"#configuration-setting-value": key})
	chrome.submit("preview")
	chrome.wait(fmt.Sprintf(`(() => {
		const p = document.getElementById('bind-draft-preview');
		return document.activeElement === p && p.textContent.includes('Failed')
			&& p.textContent.includes('browser-update.conf:1') && !p.querySelector('input[name=draft]')
			&& !document.documentElement.innerHTML.includes(%q) && document.scripts[0].nonce === window.servicesNonce;
	})()`, badSecret))
	writeKey(goodSecret)
	chrome.submit("preview")
	chrome.wait(fmt.Sprintf(`(() => {
		const p = document.getElementById('bind-draft-preview');
		return p?.querySelector('input[name=draft]') && p.textContent.includes('rndc reconfig')
			&& !document.documentElement.innerHTML.includes(%q);
	})()`, goodSecret))
	chrome.submit("activate")
	chrome.activeResult()

	openSetting(bind.ConfigZoneScope, "example.test", "internal", "update-policy")
	chrome.fill(map[string]string{"#configuration-setting-value": "rules", "#configuration-setting-entries": "grant browser-update. invalid-rule example.test. A;"})
	chrome.submit("preview")
	chrome.wait(`document.querySelector('#bind-draft-preview')?.textContent.includes('Failed') && !document.querySelector('input[name=draft]')`)
	chrome.fill(map[string]string{"#configuration-setting-entries": "grant browser-update. zonesub A AAAA;"})
	chrome.submit("preview")
	chrome.wait(`!!document.querySelector('input[name=draft]') && document.querySelector('#bind-draft-preview')?.textContent.includes('Passed')`)

	openSetting(bind.ConfigStatisticsScope, "", "", "inet")
	chrome.fill(map[string]string{"#configuration-setting-port": "18084"})
	chrome.submit("preview")
	chrome.wait(`!!document.querySelector('input[name=draft]') && document.querySelector('#bind-draft-preview')?.textContent.includes('inet 127.0.0.1 port 18084')`)
	chrome.submit("activate")
	chrome.activeResult()
}
