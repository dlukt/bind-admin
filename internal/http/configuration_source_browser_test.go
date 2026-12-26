package http

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

func checkConfigurationSourceBrowser(t *testing.T, ctx context.Context, browser *cdpConn, session, base string, fixture bindTestFixture) {
	t.Helper()
	rndc, err := os.ReadFile(fixture.config.Tools.RNDC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.WriteFile(fixture.config.Tools.RNDC, rndc, 0o700); err != nil {
			t.Error(err)
		}
	}()
	original := configurationSourceFixture(t, fixture)
	run := func(script string) {
		t.Helper()
		if err := browser.eval(ctx, session, script); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(script string) {
		t.Helper()
		if err := browser.waitExpr(ctx, session, script); err != nil {
			t.Fatal(err)
		}
	}
	enter := func() {
		t.Helper()
		if err := pressKey(ctx, browser, session, "Enter", "Enter", 13, "\r"); err != nil {
			t.Fatal(err)
		}
	}
	if err := browser.callSession(ctx, session, "Page.navigate", map[string]any{"url": base + "/configuration"}, nil); err != nil {
		t.Fatal(err)
	}
	wait(`location.pathname === "/configuration" && document.readyState === "complete"`)
	run(`document.querySelector('[aria-label^="Edit source"][aria-label$="/named.conf"]').focus()`)
	enter()
	wait(fmt.Sprintf(`(() => {
		const source = document.getElementById('configuration-source');
		return location.pathname === "/configuration/source" && document.readyState === "complete"
			&& source?.value.startsWith('\n') && source.value.includes('[redacted:2]') && !source.value.includes(%q);
	})()`, bindTestSecret))

	edit := func(from, to string) {
		t.Helper()
		run(fmt.Sprintf(`(() => {
			const source = document.getElementById('configuration-source');
			source.value = source.value.replace(%q, %q);
			source.dispatchEvent(new Event('input', {bubbles: true}));
			source.form.querySelector('button[type=submit]').focus();
		})()`, from, to))
	}
	edit("; };", "; }; acl first_preview { none; };")
	enter()
	wait(`location.pathname === "/configuration/source" && document.activeElement?.id === "bind-draft-preview"
		&& document.getElementById("bind-draft-preview").textContent.includes("first_preview")`)
	edit("first_preview", "browser_confirmed")
	wait(`document.querySelector('form[action="/configuration/activate"] button').disabled
		&& document.getElementById("draft-confirm-title").parentElement.hidden`)
	enter()
	wait(fmt.Sprintf(`document.activeElement?.id === "bind-draft-preview"
		&& document.activeElement.textContent.includes("browser_confirmed")
		&& document.activeElement.textContent.includes("[redacted]")
		&& !document.activeElement.textContent.includes(%q)
		&& !document.querySelector('form[action="/configuration/activate"] button').disabled`, bindTestSecret))
	run(`document.querySelector('form[action="/configuration/activate"] button').focus()`)
	enter()
	wait(`location.pathname === "/configuration/source" && document.activeElement?.id === "bind-draft-preview"
		&& document.querySelector('[data-activation-outcome="active"]') !== null`)
	want := strings.Replace(original, "; };", "; }; acl browser_confirmed { none; };", 1)
	if saved, err := os.ReadFile(fixture.config.MainConfig); err != nil || string(saved) != want {
		t.Fatalf("browser activation changed bytes outside the selected edit: %v", err)
	}
}
