package http

import (
	"context"
	"testing"
)

func checkConfigurationSettingsBrowser(t *testing.T, ctx context.Context, browser *cdpConn, session, base string) {
	t.Helper()
	if err := browser.callSession(ctx, session, "Page.navigate", map[string]any{"url": base + "/configuration"}, nil); err != nil {
		t.Fatal(err)
	}
	wait := func(script string) {
		t.Helper()
		if err := browser.waitExpr(ctx, session, script); err != nil {
			t.Fatal(err)
		}
	}
	run := func(script string) {
		t.Helper()
		if err := browser.eval(ctx, session, script); err != nil {
			t.Fatal(err)
		}
	}
	enter := func() {
		t.Helper()
		if err := pressKey(ctx, browser, session, "Enter", "Enter", 13, "\r"); err != nil {
			t.Fatal(err)
		}
	}
	wait(`location.pathname === "/configuration" && document.readyState === "complete"`)
	run(`document.querySelector('a[href="/configuration/settings"]').focus()`)
	enter()
	wait(`location.pathname === "/configuration/settings" && document.readyState === "complete" && !!document.querySelector('[data-setting="recursion"]')`)
	run(`document.querySelector('[data-setting="recursion"]').focus()`)
	enter()
	wait(`document.querySelector('#configuration-setting-value')?.value === 'no' && document.readyState === 'complete'`)
	run(`(() => {
		window.settingsNonce = document.scripts[0].nonce;
		const setting = document.getElementById('configuration-setting-value');
		setting.value = 'yes';
		setting.dispatchEvent(new Event('input', {bubbles: true}));
		setting.form.querySelector('button').focus();
	})()`)
	enter()
	wait(`(() => {
		const preview = document.getElementById('bind-draft-preview');
		return location.pathname === '/configuration/settings' && document.activeElement === preview
			&& document.scripts[0].nonce === window.settingsNonce && preview.textContent.includes('recursion yes')
			&& !preview.querySelector('form[action="/configuration/activate"] button').disabled;
	})()`)
	run(`(() => {
		const setting = document.getElementById('configuration-setting-value');
		setting.value = 'no';
		setting.dispatchEvent(new Event('input', {bubbles: true}));
	})()`)
	wait(`document.querySelector('form[action="/configuration/activate"] button').disabled
		&& document.getElementById('draft-confirm-title').parentElement.hidden`)
}
