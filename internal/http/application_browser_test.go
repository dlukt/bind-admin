package http

import (
	"context"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlukt/bind-admin/internal/journal"
)

func TestApplicationLayoutBrowser(t *testing.T) {
	chrome := findChrome(t)
	if chrome == "" {
		t.Skip("no Chromium found; set CHROME to verify the application layout")
	}
	fixture := openBindTestFixture(t)
	server := httptest.NewUnstartedServer(nil)
	history := openTestJournal(t)
	app, err := NewHandler(Config{BaseURL: "http://" + server.Listener.Addr().String(), BIND: fixture.instance}, openTestAccounts(t),
		history.Recorder(slog.New(slog.DiscardHandler)), history.Search)
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler = app
	server.Start()
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	profile, err := os.MkdirTemp("", "app-layout-chromium-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(profile)
	cmd := exec.CommandContext(ctx, chrome,
		"--headless=new", "--disable-gpu", "--no-sandbox",
		"--remote-debugging-port=0", "--remote-allow-origins=*",
		"--user-data-dir="+profile, "about:blank",
	)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	wsURL, err := waitDevtools(ctx, stderr)
	if err != nil {
		t.Fatal(err)
	}
	browser, err := dialCDP(ctx, wsURL)
	if err != nil {
		t.Fatal(err)
	}
	defer browser.Close()

	var target struct {
		TargetID string `json:"targetId"`
	}
	if err := browser.call(ctx, "Target.createTarget", map[string]any{"url": "about:blank"}, &target); err != nil {
		t.Fatal(err)
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := browser.call(ctx, "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached); err != nil {
		t.Fatal(err)
	}
	session := attached.SessionID

	call := func(method string, args any) {
		t.Helper()
		if err := browser.callSession(ctx, session, method, args, nil); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(expression string) {
		t.Helper()
		if err := browser.waitExpr(ctx, session, expression); err != nil {
			t.Fatal(err)
		}
	}
	focus := func(id string) {
		t.Helper()
		if err := pressFocus(ctx, browser, session, id); err != nil {
			t.Fatal(err)
		}
	}
	key := func(name string, code int) {
		t.Helper()
		var text string
		if name == "Enter" {
			text = "\r"
		}
		if err := pressKey(ctx, browser, session, name, name, code, text); err != nil {
			t.Fatal(err)
		}
	}
	assertCSP := func() {
		t.Helper()
		var violations []string
		if err := browser.evalInto(ctx, session, "window.layoutCSPViolations", &violations); err != nil {
			t.Fatal(err)
		}
		if len(violations) != 0 {
			t.Fatalf("layout violated the document CSP: %v", violations)
		}
		wait(`document.scripts.length === (["/", "/zones", "/zones/detail", "/configuration", "/operations"].includes(location.pathname) ? 3 : 2)
			&& Array.from(document.scripts).every(script => script.nonce && script.nonce === document.scripts[0].nonce)`)
	}
	viewport := func(width, height int, mobile bool) {
		t.Helper()
		call("Emulation.setDeviceMetricsOverride", map[string]any{
			"width": width, "height": height, "mobile": mobile, "deviceScaleFactor": 1,
		})
	}
	systemTheme := func(value string) {
		t.Helper()
		call("Emulation.setEmulatedMedia", map[string]any{
			"features": []map[string]string{{"name": "prefers-color-scheme", "value": value}},
		})
	}
	openMenu := func() {
		t.Helper()
		focus("account-menu-trigger")
		key("ArrowDown", 40)
		wait(`document.getElementById("account-menu-trigger")?.getAttribute("aria-expanded") === "true"
			&& document.activeElement?.value === "en"`)
	}

	call("Page.enable", nil)
	call("Network.enable", nil)
	call("Network.setExtraHTTPHeaders", map[string]any{"headers": map[string]string{"Accept-Language": "en"}})
	call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `
		window.layoutCSPViolations = [];
		window.layoutDatastarReady = false;
		document.addEventListener("datastar-ready", () => {
			window.layoutDatastarReady = true;
		}, {once: true});
		document.addEventListener("securitypolicyviolation", event => {
			window.layoutCSPViolations.push(event.violatedDirective + ": " + event.blockedURI);
		});
	`})
	viewport(1280, 800, false)
	systemTheme("dark")
	signIn := func() {
		t.Helper()
		wait(`location.pathname === "/login" && document.readyState === "complete"`)
		if err := browser.eval(ctx, session, `
			document.getElementById("login-email").value = "admin@example.com";
			document.getElementById("login-password").value = "valid-test-password";
		`); err != nil {
			t.Fatal(err)
		}
		focus("login-password")
		key("Enter", 13)
		wait(`location.pathname === "/" && !!window.templ?.sidebar && document.readyState === "complete"`)
		wait(`!document.cookie.includes("bind_admin_session")`)
	}
	call("Page.navigate", map[string]any{"url": server.URL + "/"})
	signIn()
	wait(`getComputedStyle(document.documentElement).colorScheme === "dark"`)

	key("Tab", 9)
	wait(`document.activeElement?.getAttribute("href") === "#main"`)
	key("Enter", 13)
	wait(`document.activeElement?.id === "main"`)

	focus("sidebar-trigger")
	key("Enter", 13)
	wait(`document.getElementById("sidebar-trigger").getAttribute("aria-expanded") === "false"
		&& document.querySelector("[data-templ-sidebar-id]").dataset.state === "collapsed"
		&& document.querySelector("[data-slot=sidebar-container]").getBoundingClientRect().width <= 49`)
	openMenu()
	key("Escape", 27)
	wait(`document.activeElement?.id === "account-menu-trigger"
		&& document.activeElement.getAttribute("aria-expanded") === "false"`)
	assertCSP()

	if err := browser.eval(ctx, session, `document.querySelector("nav a[href='/zones']").focus()`); err != nil {
		t.Fatal(err)
	}
	key("Enter", 13)
	wait(`location.pathname === "/zones" && document.querySelector("h1")?.textContent === "Zones"
		&& document.querySelector("[data-templ-sidebar-id]")?.dataset.state === "collapsed"
		&& !!window.templ?.sidebar`)
	wait(`document.querySelector("[data-slot=breadcrumb-page]")?.textContent === "Zones"
		&& document.querySelector("nav a[aria-current=page]")?.getAttribute("href") === "/zones"`)
	wait(`document.querySelector("form[data-dsx-navigate-active]") && document.querySelectorAll("#bind-zone-results tbody tr").length === 4`)
	if err := browser.eval(ctx, session, `
		window.zoneDocumentNonce = document.scripts[0].nonce;
		document.querySelector("#zone-view").value = "private-public";
		document.querySelector("#zone-type").value = "primary";
		document.querySelector("#zone-query").value = "example";
		document.querySelector("form[role=search]").requestSubmit();
	`); err != nil {
		t.Fatal(err)
	}
	wait(`location.search === "?q=example&type=primary&view=private-public"
		&& document.scripts[0].nonce === window.zoneDocumentNonce
		&& document.querySelectorAll("#bind-zone-results tbody tr").length === 1`)
	assertCSP()
	if err := browser.eval(ctx, session, `document.querySelector("#bind-zone-results tbody a").click()`); err != nil {
		t.Fatal(err)
	}
	wait(`location.pathname === "/zones/detail" && document.querySelector("form[data-dsx-navigate-active]")
		&& document.querySelector("#bind-zone-status").textContent.includes("2402")`)
	if err := os.WriteFile(filepath.Join(fixture.dir, "serial"), []byte("2403\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := browser.eval(ctx, session, `
		window.zoneDocumentNonce = document.scripts[0].nonce;
		document.querySelector("form[data-dsx-navigate]").requestSubmit();
	`); err != nil {
		t.Fatal(err)
	}
	wait(`document.querySelector("#bind-zone-live-title").parentElement.textContent.includes("2403")
		&& document.scripts[0].nonce === window.zoneDocumentNonce`)
	assertCSP()
	call("Page.navigate", map[string]any{"url": server.URL + "/zones"})
	wait(`location.pathname === "/zones" && document.readyState === "complete"`)
	checkDraftPreviewBrowser(t, ctx, browser, session, fixture)
	assertCSP()
	checkConfigurationSourceBrowser(t, ctx, browser, session, server.URL, fixture)
	assertCSP()
	checkConfigurationSettingsBrowser(t, ctx, browser, session, server.URL)
	assertCSP()
	checkCatalogAndPolicyBrowser(t, ctx, browser, session, server.URL, fixture)
	assertCSP()
	call("Page.navigate", map[string]any{"url": server.URL + "/zones"})
	wait(`location.pathname === "/zones" && document.readyState === "complete"`)

	openMenu()
	key("ArrowDown", 40)
	wait(`document.activeElement?.value === "de"`)
	key("Enter", 13)
	wait(`location.pathname === "/zones" && document.documentElement.lang === "de"
		&& document.querySelector("h1")?.textContent === "Zonen"`)
	wait(`document.querySelector("[role=status]")?.textContent === "Sprache gespeichert."`)
	assertCSP()

	for _, step := range []struct {
		selected string
		arrows   int
		scheme   string
	}{
		{selected: "light", arrows: 2, scheme: "light"},
		{selected: "dark", arrows: 3, scheme: "dark"},
		{selected: "system", arrows: 4, scheme: "dark"},
	} {
		wait(`!!window.templ?.sidebar && document.readyState === "complete"`)
		openMenu()
		for range step.arrows {
			key("ArrowDown", 40)
		}
		wait(fmt.Sprintf("document.activeElement?.value === %q", step.selected))
		key("Enter", 13)
		expectedClass := step.selected
		if step.selected == "system" {
			expectedClass = ""
		}
		wait(fmt.Sprintf(`document.documentElement.className === %q &&
			getComputedStyle(document.documentElement).colorScheme === %q &&
			document.querySelector("[role=status]")?.textContent === "Farbschema gespeichert."`, expectedClass, step.scheme))
		assertCSP()
	}

	systemTheme("light")
	wait(`getComputedStyle(document.documentElement).colorScheme === "light"`)
	viewport(390, 844, true)
	wait(`document.querySelector("#mobile-sidebar-trigger")?.getClientRects().length === 1
		&& !!window.templ?.sidebar && window.templ.sidebar.isMobile()`)
	focus("mobile-sidebar-trigger")
	key("Enter", 13)
	wait(`document.getElementById("mobile-sidebar-trigger")?.getAttribute("aria-expanded") === "true"
		&& document.getElementById("application-sidebar-mobile")?.contains(document.activeElement)`)
	wait(`document.getElementById("application-sidebar-mobile")?.getAttribute("aria-modal") === "true"
		&& document.querySelector("#application-sidebar-mobile [data-slot=sheet-title]")?.textContent.trim() === "Hauptnavigation"
		&& document.querySelector("#application-sidebar-mobile [data-slot=sheet-close]")?.textContent.trim() === "Navigation schließen"`)
	for range 8 {
		key("Tab", 9)
		wait(`document.getElementById("application-sidebar-mobile")?.contains(document.activeElement)`)
	}
	// Press Escape from a link whose desktop tooltip is hidden in the drawer.
	if err := browser.eval(ctx, session, `document.querySelector("#application-sidebar-mobile .application-brand-link").focus()`); err != nil {
		t.Fatal(err)
	}
	key("Tab", 9)
	wait(`document.activeElement?.matches("#application-sidebar-mobile nav a[href='/']") === true`)
	key("Escape", 27)
	wait(`document.activeElement?.id === "mobile-sidebar-trigger"
		&& document.activeElement.getAttribute("aria-expanded") === "false"`)

	key("Enter", 13)
	wait(`document.getElementById("application-sidebar-mobile")?.contains(document.activeElement)`)
	if err := browser.eval(ctx, session, `document.querySelector("#application-sidebar-mobile a[href='/operations']").focus()`); err != nil {
		t.Fatal(err)
	}
	key("Enter", 13)
	wait(`location.pathname === "/operations" && document.querySelector("h1")?.textContent === "Betrieb"
		&& document.querySelector("[data-templ-sidebar-id]")?.dataset.state === "collapsed"
		&& document.getElementById("mobile-sidebar-trigger")?.getAttribute("aria-expanded") === "false"`)
	assertCSP()

	openMenu()
	for range 5 {
		key("ArrowDown", 40)
	}
	wait(`document.activeElement?.id === "sign-out-action" && document.activeElement?.textContent.trim() === "Abmelden"`)
	key("Enter", 13)
	signIn()

	// Render and submit the HTML fallback with browser scripting disabled.
	call("Emulation.setScriptExecutionDisabled", map[string]any{"value": true})
	call("Page.navigate", map[string]any{"url": server.URL + "/configuration"})
	wait(`location.pathname === "/configuration"
		&& document.querySelector(".application-fallback-navigation a[href='/zones']")?.getClientRects().length === 1`)
	if err := browser.eval(ctx, session, `document.querySelector(".application-account-fallback summary").focus()`); err != nil {
		t.Fatal(err)
	}
	key("Enter", 13)
	wait(`document.querySelector(".application-account-fallback")?.open === true`)
	key("Tab", 9)
	wait(`document.activeElement?.name === "language" && document.activeElement?.value === "en"`)
	key("Enter", 13)
	wait(`location.pathname === "/configuration" && document.documentElement.lang === "en"
		&& document.querySelector("[role=status]")?.textContent === "Language saved."`)
	if err := browser.eval(ctx, session, `
		document.querySelector("#configuration-kind").value = "directives";
		document.querySelector("#configuration-query").value = "recursion";
	`); err != nil {
		t.Fatal(err)
	}
	focus("configuration-query")
	key("Enter", 13)
	wait(`location.pathname === "/configuration" && new URLSearchParams(location.search).get("q") === "recursion"
		&& document.querySelectorAll("#bind-configuration-results tbody tr").length === 1
		&& document.querySelector("#bind-configuration-results tbody").textContent.includes("recursion")`)

	if err := browser.eval(ctx, session, `document.querySelector(".application-account-fallback summary").focus()`); err != nil {
		t.Fatal(err)
	}
	key("Enter", 13)
	if err := browser.eval(ctx, session, `document.querySelector('.application-account-fallback button[form="sign-out-form"]').focus()`); err != nil {
		t.Fatal(err)
	}
	key("Enter", 13)
	wait(`location.pathname === "/login" && document.querySelector("h1")?.textContent === "Sign in"`)
	eval := func(script string) {
		t.Helper()
		if err := browser.eval(ctx, session, script); err != nil {
			t.Fatal(err)
		}
	}
	eval(`
		document.getElementById("login-email").value = "admin@example.com";
		document.getElementById("login-password").value = "valid-test-password";
	`)
	focus("login-password")
	key("Enter", 13)
	wait(`location.pathname === "/" && document.querySelector("h1")?.textContent === "Overview"`)

	// Use the native account forms at the mobile viewport with scripting disabled.
	call("Page.navigate", map[string]any{"url": server.URL + "/administration"})
	wait(`document.querySelector("h1")?.textContent === "Administration"
		&& document.documentElement.scrollWidth <= window.innerWidth`)
	eval(`
		document.getElementById("create-user-email").value = "reader.browser@example.com";
		document.getElementById("create-user-username").value = "browser-reader";
		document.getElementById("create-user-password").value = "reader-browser-password";
	`)
	focus("create-user-password")
	key("Enter", 13)
	wait(`document.querySelector("[role=status]")?.textContent === "User account created."
		&& Array.from(document.querySelectorAll(".administration-user h3")).some(h => h.textContent === "browser-reader")`)
	eval(`document.querySelector('.administration-heading a[href="/journal"]').focus()`)
	key("Enter", 13)
	wait(`location.pathname === "/journal" && document.querySelector("h1")?.textContent === "Change history"
		&& document.querySelectorAll("#journal-entries tbody tr").length > 1
		&& document.documentElement.scrollWidth <= window.innerWidth`)
	eval(fmt.Sprintf(`document.getElementById("journal-action").value = %q`, journal.CreateAccount))
	focus("journal-target")
	key("Enter", 13)
	wait(`new URLSearchParams(location.search).get("action") === "account.create"
		&& document.querySelectorAll("#journal-entries tbody tr").length === 1
		&& document.querySelector("#journal-entries tbody").textContent.includes("Succeeded")`)
	assertCSP()
	call("Page.navigate", map[string]any{"url": server.URL + "/administration"})
	wait(`location.pathname === "/administration" && document.getElementById("invite-user-email") !== null`)
	eval(`
		document.getElementById("invite-user-email").value = "invitee.browser@example.com";
		document.getElementById("invite-user-username").value = "browser-invitee";
		document.querySelector('form[action="/administration/invitations"] button[type=submit]').focus();
	`)
	key("Enter", 13)
	wait(`document.querySelector("h1")?.textContent === "Invitation ready"
		&& document.getElementById("issued-invitation-code").readOnly`)
	var code string
	if err := browser.evalInto(ctx, session, `document.getElementById("issued-invitation-code").value`, &code); err != nil {
		t.Fatal(err)
	}
	call("Page.navigate", map[string]any{"url": server.URL + "/administration"})
	wait(`document.querySelector("h1")?.textContent === "Administration"
		&& document.querySelector(".administration-user summary") !== null`)
	eval(`document.querySelector(".administration-user summary").focus()`)
	key("Enter", 13)
	wait(`document.querySelector(".administration-user details").open`)
	key("Tab", 9)
	wait(`document.activeElement?.textContent.trim() === "Confirm revocation"`)
	key("Enter", 13)
	wait(`location.pathname === "/login"
		&& document.querySelector("[role=status]")?.textContent === "All sessions for the account were revoked."`)
	eval(`document.querySelector('a[href="/invitation"]').focus()`)
	key("Enter", 13)
	wait(`location.pathname === "/invitation" && document.getElementById("invitation-code") !== null`)
	eval(fmt.Sprintf(`
		document.getElementById("invitation-code").value = %q;
		document.getElementById("invitation-password").value = "invitation-browser-password";
		document.getElementById("invitation-confirmation").value = "invitation-browser-password";
	`, code))
	focus("invitation-confirmation")
	key("Enter", 13)
	wait(`location.pathname === "/login" &&
		document.querySelector("[role=status]")?.textContent.startsWith("Invitation accepted.")`)
}
