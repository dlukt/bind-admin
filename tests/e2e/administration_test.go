//go:build e2e

package e2e

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/journal"
)

func testProductionAdministration(t *testing.T, base string, db *sql.DB, transport http.RoundTripper) {
	t.Helper()
	anotherBrowser := func() formBrowser {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{
			Transport: transport, Jar: jar, Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		return formBrowser{t: t, base: base, client: client, language: "en"}
	}
	admin := anotherBrowser()
	admin.language = "de"
	guest := anotherBrowser()

	const adminPage = "/administration"
	const createPath = adminPage + "/users"
	const invitePath = adminPage + "/invitations"
	const readerEmail = "reader@example.com"
	const readerPassword = "reader-test-password"
	const inviteeEmail = "invitee@example.com"
	const inviteePassword = "invitee-test-password"

	guest.expect(http.MethodGet, adminPage, nil, http.StatusSeeOther, "/login")
	guest.expect(http.MethodGet, "/journal", nil, http.StatusSeeOther, "/login")
	admin.signIn(testAdministratorEmail, testAdministratorPassword)
	_, page := admin.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")
	adminID := userID(t, page, "admin")
	if !strings.Contains(page, "Benutzer einladen") || !strings.Contains(page, "Alle Sitzungen widerrufen") {
		t.Fatal("administration omitted the German forms")
	}
	csrf := csrfValue(t, []byte(page))

	_, response := admin.expect(http.MethodPost, createPath, url.Values{
		"csrf": {csrf}, "email": {readerEmail}, "username": {"reader"}, "role": {"owner"}, "password": {readerPassword},
	}, http.StatusUnprocessableEntity, "")
	if strings.Contains(response, readerPassword) || !strings.Contains(response, "Geben Sie eine gültige E-Mail-Adresse") {
		t.Fatal("creation failure omitted the localized error or echoed the password")
	}
	admin.expect(http.MethodPost, createPath, url.Values{
		"csrf": {"invalid"}, "email": {readerEmail}, "username": {"reader"}, "role": {"user"}, "password": {readerPassword},
	}, http.StatusForbidden, "")
	admin.expect(http.MethodPost, createPath, url.Values{
		"csrf": {csrf}, "email": {readerEmail}, "username": {"reader"}, "role": {"user"}, "password": {readerPassword},
	}, http.StatusSeeOther, adminPage)
	_, page = admin.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")
	if !strings.Contains(page, "Benutzerkonto angelegt.") {
		t.Fatal("creation message missing after redirect")
	}
	readerID := userID(t, page, "reader")
	successSearch := url.Values{
		"actor": {adminID}, "target": {readerID}, "action": {"account.create"}, "result": {"succeeded"},
	}
	_, created := admin.expect(http.MethodGet, "/journal?"+successSearch.Encode(), nil, http.StatusOK, "")
	if !strings.Contains(created, `<h1>Änderungsverlauf</h1>`) || !strings.Contains(created, `data-journal-result="succeeded">Erfolgreich`) ||
		!strings.Contains(created, `<code class="journal-object-id">`+readerID+`</code>`) {
		t.Fatal("journal search did not return the successful account creation")
	}
	_, failure := admin.expect(http.MethodGet, "/journal?action=account.create&result=invalid_input", nil, http.StatusOK, "")
	if !strings.Contains(failure, `data-journal-result="invalid_input">Ungültige Eingabe`) || strings.Contains(failure, readerPassword) {
		t.Fatal("journal search missed the failed creation or returned the password")
	}

	reader := anotherBrowser()
	reader.signIn(readerEmail, readerPassword)
	secondReader := anotherBrowser()
	secondReader.signIn(readerEmail, readerPassword)
	_, readerOverview := reader.expect(http.MethodGet, "/", nil, http.StatusOK, "")
	readerCSRF := csrfValue(t, []byte(readerOverview))
	reader.expect(http.MethodGet, adminPage, nil, http.StatusForbidden, "")

	for _, path := range []string{
		createPath, invitePath, createPath + "/" + readerID + "/invitation",
		createPath + "/" + readerID + "/role", createPath + "/" + readerID + "/sessions/revoke",
	} {
		guest.expect(http.MethodPost, path, nil, http.StatusUnauthorized, "")
		reader.expect(http.MethodPost, path, url.Values{"csrf": {readerCSRF}, "role": {"admin"}}, http.StatusForbidden, "")
	}

	issue, issued := admin.expect(http.MethodPost, invitePath, url.Values{
		"csrf": {csrf}, "email": {inviteeEmail}, "username": {"invitee"}, "role": {"admin"},
	}, http.StatusOK, "")
	oldCode := invitationCode(t, issued)
	if !strings.Contains(issue.Header.Get("Cache-Control"), "no-store") || !strings.Contains(issued, base+"/invitation") {
		t.Fatal("invitation code response omitted no-store or the configured invitation address")
	}
	_, page = admin.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")
	if strings.Contains(page, oldCode) || !strings.Contains(page, "Einladung ausstehend") {
		t.Fatal("pending user listing omitted the invitation state or disclosed the code")
	}
	inviteeID := userID(t, page, "invitee")

	// A pending administrator cannot be the only remaining administrator.
	_, conflict := admin.expect(http.MethodPost, createPath+"/"+adminID+"/role",
		url.Values{"csrf": {csrf}, "role": {"user"}}, http.StatusConflict, "")
	if !strings.Contains(conflict, "Mindestens ein aktiver Administrator muss verbleiben.") {
		t.Fatal("missing localized last-administrator error")
	}

	_, login := guest.expect(http.MethodGet, "/login", nil, http.StatusOK, "")
	guest.expect(http.MethodPost, "/login", url.Values{
		"csrf": {csrfValue(t, []byte(login))}, "email": {inviteeEmail}, "password": {inviteePassword},
	}, http.StatusUnauthorized, "")
	_, acceptPage := guest.expect(http.MethodGet, "/invitation", nil, http.StatusOK, "")
	acceptCSRF := csrfValue(t, []byte(acceptPage))
	guest.expect(http.MethodPost, "/invitation", url.Values{
		"csrf": {csrfValue(t, []byte(login))}, "code": {oldCode}, "password": {inviteePassword}, "confirmation": {inviteePassword},
	}, http.StatusForbidden, "")
	badInvitation := func(code, password, message string) {
		t.Helper()
		_, rejected := guest.expect(http.MethodPost, "/invitation", url.Values{
			"csrf": {acceptCSRF}, "code": {code}, "password": {password}, "confirmation": {password},
		}, http.StatusUnprocessableEntity, "")
		if !strings.Contains(rejected, message) || strings.Contains(rejected, code) || strings.Contains(rejected, password) {
			t.Fatal("invitation rejection omitted feedback or disclosed a credential")
		}
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE verification_tokens SET expires_at = created_at WHERE user_id = $1`, inviteeID); err != nil {
		t.Fatal(err)
	}
	badInvitation(oldCode, inviteePassword, "invalid or has expired")
	renew := func() string {
		t.Helper()
		_, renewed := admin.expect(http.MethodPost, createPath+"/"+inviteeID+"/invitation", url.Values{"csrf": {csrf}}, http.StatusOK, "")
		return invitationCode(t, renewed)
	}
	replacement := renew()
	code := renew()
	if oldCode == replacement || replacement == code {
		t.Fatal("renewing an invitation reused its code")
	}
	badInvitation(replacement, inviteePassword, "invalid or has expired")
	badInvitation(code, "tiny", "Enter a password between")
	guest.expect(http.MethodPost, "/invitation", url.Values{
		"csrf": {acceptCSRF}, "code": {code}, "password": {inviteePassword}, "confirmation": {inviteePassword},
	}, http.StatusSeeOther, "/login")
	_, login = guest.expect(http.MethodGet, "/login", nil, http.StatusOK, "")
	if !strings.Contains(login, "Invitation accepted.") || strings.Contains(login, code) {
		t.Fatal("acceptance confirmation omitted feedback or disclosed the code")
	}
	guest.signIn(inviteeEmail, inviteePassword)
	guest.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")
	anonymous := anotherBrowser()
	_, acceptPage = anonymous.expect(http.MethodGet, "/invitation", nil, http.StatusOK, "")
	anonymous.expect(http.MethodPost, "/invitation", url.Values{
		"csrf": {csrfValue(t, []byte(acceptPage))}, "code": {code}, "password": {inviteePassword}, "confirmation": {inviteePassword},
	}, http.StatusUnprocessableEntity, "")

	// Both existing browsers observe promotion and demotion without a new login.
	rolePath := createPath + "/" + readerID + "/role"
	admin.expect(http.MethodPost, rolePath, url.Values{"csrf": {csrf}, "role": {"admin"}}, http.StatusSeeOther, adminPage)
	reader.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")
	secondReader.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")
	_, promoted := reader.expect(http.MethodGet, "/journal?"+successSearch.Encode(), nil, http.StatusOK, "")
	if !strings.Contains(promoted, `data-journal-result="succeeded">Succeeded`) {
		t.Fatal("newly promoted administrator could not see the historical account creation")
	}
	admin.expect(http.MethodPost, rolePath, url.Values{"csrf": {csrf}, "role": {"user"}}, http.StatusSeeOther, adminPage)
	reader.expect(http.MethodGet, adminPage, nil, http.StatusForbidden, "")
	secondReader.expect(http.MethodGet, adminPage, nil, http.StatusForbidden, "")
	_, demoted := reader.expect(http.MethodGet, "/journal?"+successSearch.Encode(), nil, http.StatusOK, "")
	if !strings.Contains(demoted, `id="journal-empty"`) || strings.Contains(demoted, `id="journal-entries"`) {
		t.Fatal("a demoted account could still see a private historical entry")
	}
	_, invitations := admin.expect(http.MethodGet, "/journal?target=Benutzerkonto&result=succeeded", nil, http.StatusOK, "")
	if !strings.Contains(invitations, "Einladung erneuern</td>") {
		t.Fatal("journal omitted the renewal events from the localized target search")
	}
	for _, secret := range []string{oldCode, replacement, code, inviteePassword, readerPassword, acceptCSRF} {
		if strings.Contains(invitations, secret) {
			t.Fatal("journal page disclosed a credential")
		}
	}
	_, tableRows, _ := strings.Cut(invitations, "<tbody>")
	tableRows, _, _ = strings.Cut(tableRows, "</tbody>")
	if strings.Contains(tableRows, csrf) {
		t.Fatal("the viewer's form token was rendered as historical data")
	}

	admin.expect(http.MethodPost, createPath+"/"+readerID+"/sessions/revoke",
		url.Values{"csrf": {csrf}}, http.StatusSeeOther, adminPage)
	reader.expect(http.MethodGet, "/", nil, http.StatusSeeOther, "/login")
	secondReader.expect(http.MethodGet, "/", nil, http.StatusSeeOther, "/login")
	guest.expect(http.MethodGet, adminPage, nil, http.StatusOK, "")

	admin.expect(http.MethodPost, createPath+"/"+adminID+"/sessions/revoke",
		url.Values{"csrf": {csrf}}, http.StatusSeeOther, "/login")
	_, login = admin.expect(http.MethodGet, "/login", nil, http.StatusOK, "")
	if !strings.Contains(login, "Alle Sitzungen des Kontos wurden widerrufen.") {
		t.Fatal("revoking one's own sessions omitted the German confirmation")
	}

	account := func(id string) access.Object { return access.Object{Kind: access.Account, ID: id} }
	requireJournalEvents(t, db, []journal.Event{
		{Actor: core.ID(adminID), Target: account(readerID), Action: journal.CreateAccount, Result: journal.Succeeded},
		{Actor: core.ID(adminID), Target: account(readerID), Action: journal.UpdateRole, Result: journal.Succeeded},
		{Actor: core.ID(adminID), Target: account(adminID), Action: journal.UpdateRole, Result: journal.InvalidInput},
		{Actor: core.ID(adminID), Target: account(readerID), Action: journal.RevokeSessions, Result: journal.Succeeded},
		{Actor: core.ID(adminID), Target: account(inviteeID), Action: journal.InviteAccount, Result: journal.Succeeded},
		{Actor: core.ID(adminID), Target: account(inviteeID), Action: journal.RenewInvitation, Result: journal.Succeeded},
		{Actor: core.ID(inviteeID), Target: account(inviteeID), Action: journal.AcceptInvitation, Result: journal.Succeeded},
		{Actor: core.ID(readerID), Target: access.Object{Kind: access.Administration}, Action: journal.UpdateRole, Result: journal.Forbidden},
		{Target: account(""), Action: journal.AcceptInvitation, Result: journal.InvalidInput},
	})
	for _, event := range readJournalEvents(t, db) {
		data := string(event.Actor) + event.Target.ID + string(event.Target.Kind) + string(event.Action) + string(event.Result)
		for _, secret := range []string{oldCode, replacement, code, inviteePassword, readerPassword, csrf, acceptCSRF} {
			if strings.Contains(data, secret) {
				t.Fatal("the journal disclosed a credential")
			}
		}
	}
}

type formBrowser struct {
	t        *testing.T
	base     string
	client   *http.Client
	language string
}

func (b formBrowser) expect(method, path string, fields url.Values, status int, location string) (*http.Response, string) {
	b.t.Helper()
	req, err := http.NewRequestWithContext(b.t.Context(), method, b.base+path, strings.NewReader(fields.Encode()))
	if err != nil {
		b.t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", b.base)
	}
	req.Header.Set("Accept-Language", b.language)
	res, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	if res.StatusCode != status || res.Header.Get("Location") != location {
		b.t.Fatalf("%s %s returned %d and redirect %q, want %d and %q", method, path, res.StatusCode, res.Header.Get("Location"), status, location)
	}
	return res, string(body)
}

func (b formBrowser) signIn(email, password string) {
	b.t.Helper()
	_, login := b.expect(http.MethodGet, "/login", nil, http.StatusOK, "")
	b.expect(http.MethodPost, "/login", url.Values{
		"csrf": {csrfValue(b.t, []byte(login))}, "email": {email}, "password": {password},
	}, http.StatusSeeOther, "/")
}

var issuedCode = regexp.MustCompile(`id="issued-invitation-code"[^>]*value="(invite-[A-Z2-7]+)"`)

func invitationCode(t *testing.T, html string) string {
	t.Helper()
	match := issuedCode.FindStringSubmatch(html)
	if len(match) != 2 {
		t.Fatal("expected an invitation code input")
	}
	return match[1]
}

func userID(t *testing.T, html, username string) string {
	t.Helper()
	for _, row := range strings.Split(html, `<li class="administration-card administration-user">`)[1:] {
		if strings.Contains(row, "<h3>"+username+"</h3>") {
			match := roleURL.FindStringSubmatch(row)
			if len(match) == 2 {
				return match[1]
			}
		}
	}
	t.Fatalf("no role form for %s", username)
	return ""
}

var roleURL = regexp.MustCompile(`action="/administration/users/([0-9a-f-]+)/role"`)
