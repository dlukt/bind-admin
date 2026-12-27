package http

import (
	"context"
	"testing"

	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func checkCatalogAndPolicyBrowser(t *testing.T, ctx context.Context, browser *cdpConn, session, base string, fixture bindTestFixture) {
	t.Helper()
	addCatalogPolicyFixture(t, fixture)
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
	navigate := func(path string) {
		t.Helper()
		if err := browser.callSession(ctx, session, "Page.navigate", map[string]any{"url": base + path}, nil); err != nil {
			t.Fatal(err)
		}
	}
	navigate("/zones")
	wait(`location.pathname === '/zones' && !!document.querySelector('a[href="/zones/catalogs"]')`)
	run(`document.querySelector('a[href="/zones/catalogs"]').click()`)
	wait(`location.pathname === '/zones/catalogs' && !!document.querySelector('.bind-table tbody a')`)
	run(`document.querySelector('.bind-table tbody a').click()`)
	wait(`document.readyState === 'complete'
		&& document.querySelector('#catalog-detail-title')?.textContent.includes('catalog.test.') === true
		&& document.querySelector('#catalog-members-title')?.parentElement.textContent.includes('visible.zones.catalog.test.') === true
		&& !document.querySelector('main').textContent.includes('private-catalog-reference')`)
	run(`(() => {
		const filter = document.getElementById('catalog-member-query');
		filter.value = 'visible';
		filter.form.requestSubmit();
	})()`)
	wait(`location.search.includes('q=visible') && document.readyState === 'complete'
		&& document.querySelector('#catalog-members-title')?.parentElement.textContent.includes('visible-member.test.') === true
		&& !document.querySelector('#catalog-members-title').parentElement.textContent.includes('private-member.test.')`)
	run(`(() => {
		const refresh = document.querySelector('form[action="/zones/transfer/refresh"]');
		refresh.closest('details').querySelector('summary').click();
		refresh.querySelector('button').click();
	})()`)
	wait(`location.pathname === '/zones/detail' && document.querySelector('main')?.textContent.includes('BIND accepted the refresh request.') === true`)

	settings, err := fixture.instance.ConfigSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	scope := -1
	for i, entry := range settings.Scopes {
		if entry.Name == "internal" && entry.Class == "IN" {
			scope = i
			break
		}
	}
	if scope < 0 {
		t.Fatal("missing internal view settings")
	}
	navigate(layouts.ConfigurationSettingsURL(scope, -1))
	wait(`location.pathname === '/configuration/settings' && !!document.querySelector('[data-setting="response-policy"]')`)
	run(`document.querySelector('[data-setting="response-policy"]').click()`)
	// Datastar installs the submit handler after the form is rendered.
	wait(`window.layoutDatastarReady === true
		&& document.getElementById('configuration-setting-entries')?.value.includes('policy disabled') === true
		&& document.getElementById('configuration-setting-value')?.value === 'qname-wait-recurse no'`)
	run(`(() => {
		window.policyNonce = document.scripts[0].nonce;
		const field = document.getElementById('configuration-setting-entries');
		field.value = field.value.replace('policy disabled', 'policy given');
		field.dispatchEvent(new Event('input', {bubbles: true}));
		field.form.querySelector('button').click();
	})()`)
	wait(`(() => {
		const preview = document.getElementById('bind-draft-preview');
		return preview !== null && document.activeElement === preview
			&& !!window.policyNonce && document.scripts[0]?.nonce === window.policyNonce
			&& preview.textContent.includes('policy given') && preview.textContent.includes('named-checkconf -z')
			&& preview.querySelector('#draft-policy-zones-title')?.parentElement.textContent.includes('filter.test.') === true
			&& preview.querySelector('form[action="/configuration/activate"] button')?.disabled === false
			&& !preview.textContent.includes('private-catalog-reference');
	})()`)
	run(`document.querySelector('form[action="/configuration/activate"] button').click()`)
	wait(`!!window.policyNonce && document.scripts[0]?.nonce === window.policyNonce
		&& !!document.querySelector('[data-activation-outcome="active"]')`)
}
