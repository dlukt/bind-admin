package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/a-h/templ"
	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
)

const (
	adminToken  = "test-administrator-session"
	readerToken = "test-reader-session"
)

var (
	loopbackIP     = netip.MustParseAddr("127.0.0.1")
	sampleSessions = fixtureSessions{
		adminToken:     {ID: "admin-id", IsVerified: true, Role: core.RoleAdmin},
		readerToken:    {ID: "reader-id", IsVerified: true, Role: core.RoleUser},
		"other-reader": {ID: "other-reader-id", IsVerified: true, Role: core.RoleUser},
		"unknown-role": {ID: "unknown-role-id", IsVerified: true, Role: "unknown"},
	}
)

type fixtureSessions map[string]core.UserPublic

func (s fixtureSessions) Login(context.Context, core.LoginCommand) (core.AuthResult, error) {
	return core.AuthResult{}, core.ErrInvalidCredentials
}

func (s fixtureSessions) AuthenticateSession(_ context.Context, token string) (core.UserPublic, core.SessionPublic, error) {
	if user, ok := s[token]; ok {
		return user, core.SessionPublic{}, nil
	}
	return core.UserPublic{}, core.SessionPublic{}, core.ErrSessionNotFound
}

func (s fixtureSessions) Logout(context.Context, string) error {
	return core.ErrSessionNotFound
}

func (s fixtureSessions) ListUsers(context.Context, core.ID) ([]accounts.ManagedUser, error) {
	return []accounts.ManagedUser{{UserPublic: s[adminToken]}}, nil
}

func (s fixtureSessions) CreateUser(context.Context, core.ID, accounts.NewUser) (core.UserPublic, error) {
	return core.UserPublic{}, core.ErrInvalidInput
}

func (s fixtureSessions) InviteUser(context.Context, core.ID, accounts.NewUser) (accounts.Invitation, error) {
	return accounts.Invitation{}, core.ErrInvalidInput
}

func (s fixtureSessions) RenewInvitation(context.Context, core.ID, core.ID) (accounts.Invitation, error) {
	return accounts.Invitation{}, core.ErrUserNotFound
}

func (s fixtureSessions) AcceptInvitation(context.Context, string, string) (core.UserPublic, error) {
	return core.UserPublic{}, core.ErrTokenNotFound
}

func (s fixtureSessions) UpdateUserRole(context.Context, core.ID, core.ID, core.Role) (core.UserPublic, error) {
	return core.UserPublic{}, core.ErrUserNotFound
}

func (s fixtureSessions) RevokeUserSessions(context.Context, core.ID, core.ID) (core.UserPublic, error) {
	return core.UserPublic{}, core.ErrUserNotFound
}

func discardEvents(context.Context, journal.Event) {}

func fixtureRequest(method, path string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, body)
	req.RemoteAddr = "127.0.0.1:9999"
	return req
}

func formRequest(path string, values url.Values) *http.Request {
	req := fixtureRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func useProxy(r *http.Request, host string) {
	r.Host = host
	r.Header.Set("X-Forwarded-Proto", "https")
}

func addFixtureSession(r *http.Request, token string) {
	name := sessionCookie
	if r.Header.Get("X-Forwarded-Proto") == "https" {
		name = "__Host-" + name
	}
	r.AddCookie(&http.Cookie{Name: name, Value: token})
}

var csrfInput = regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]+)"`)

func documentCSRF(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	match := csrfInput.FindStringSubmatch(rec.Body.String())
	if len(match) != 2 {
		t.Fatalf("response %d has no CSRF input", rec.Code)
	}
	return match[1]
}

func send(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func findCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response %d has no %s cookie", rec.Code, name)
	return nil
}

func openTestAccounts(t *testing.T) *accounts.Store {
	t.Helper()
	store, err := accounts.Open(t.Context(), accounts.Config{StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close(context.Background()) })
	if err := store.BootstrapAdmin(t.Context(), "admin@example.com", "admin", "valid-test-password"); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestLoginLogoutAndConfidentialJournalFields(t *testing.T) {
	store := openTestAccounts(t)
	var journalOutput bytes.Buffer
	record := journal.NewRecorder(slog.New(slog.NewJSONHandler(&journalOutput, nil)))
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080"}, store, record, nil)
	if err != nil {
		t.Fatal(err)
	}

	anonymous := send(h, fixtureRequest(http.MethodGet, "/administration", nil))
	if anonymous.Code != http.StatusSeeOther || anonymous.Header().Get("Location") != "/login" ||
		!strings.Contains(anonymous.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("anonymous admin page returned %d and %v", anonymous.Code, anonymous.Header())
	}
	req := fixtureRequest(http.MethodGet, "/login", nil)
	req.Header.Set("Accept-Language", "de")
	loginPage := send(h, req)
	loginCSRF := documentCSRF(t, loginPage)
	loginNonce := findCookie(t, loginPage, loginCookie)
	if loginPage.Code != http.StatusOK || !strings.Contains(loginPage.Body.String(), "<h1 id=\"account-title\">Anmelden</h1>") ||
		strings.Contains(loginPage.Body.String(), loginNonce.Value) || loginNonce.MaxAge != loginCookieAge ||
		!loginNonce.HttpOnly || loginNonce.Secure || loginNonce.SameSite != http.SameSiteLaxMode || loginNonce.Domain != "" {
		t.Fatalf("unexpected login page or login cookie attributes")
	}
	assertDocumentNonce(t, loginPage)

	const privateEmail = "private-email-marker@example.com"
	const privatePassword = "private-password-marker"
	const privateQuery = "tsig-secret-query-marker"
	post := func(email, password, csrf string, challenge *http.Cookie) *http.Request {
		req := formRequest("/login?secret="+privateQuery, url.Values{
			"email": {email}, "password": {password}, csrfField: {csrf},
		})
		if challenge != nil {
			req.AddCookie(challenge)
		}
		return req
	}

	withoutCookie := send(h, post(privateEmail, privatePassword, loginCSRF, nil))
	if withoutCookie.Code != http.StatusForbidden {
		t.Fatalf("unbound login token returned %d", withoutCookie.Code)
	}
	crossOrigin := post(privateEmail, privatePassword, loginCSRF, loginNonce)
	crossOrigin.Header.Set("Origin", "http://other.example.com")
	crossOrigin.Header.Set("Sec-Fetch-Site", "same-origin")
	if rec := send(h, crossOrigin); rec.Code != http.StatusForbidden {
		t.Fatalf("login with a foreign origin returned %d", rec.Code)
	}
	bad := send(h, post(privateEmail, privatePassword, loginCSRF, loginNonce))
	wrongPassword := send(h, post("admin@example.com", privatePassword, loginCSRF, loginNonce))
	for _, rec := range []*httptest.ResponseRecorder{bad, wrongPassword} {
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "The email address or password is incorrect.") ||
			rec.Header().Get("Set-Cookie") != "" {
			t.Fatalf("invalid credentials returned %d or changed cookies", rec.Code)
		}
	}

	good := send(h, post("admin@example.com", "valid-test-password", loginCSRF, loginNonce))
	if good.Code != http.StatusSeeOther || good.Header().Get("Location") != "/" {
		t.Fatalf("login returned %d, redirect %q", good.Code, good.Header().Get("Location"))
	}
	session := findCookie(t, good, sessionCookie)
	if !session.HttpOnly || session.Secure || session.SameSite != http.SameSiteLaxMode || session.Domain != "" ||
		session.Path != "/" || !session.Expires.After(time.Now()) || findCookie(t, good, loginCookie).MaxAge != -1 {
		t.Fatal("login issued unexpected session cookie attributes")
	}
	page := fixtureRequest(http.MethodGet, "/administration", nil)
	page.AddCookie(session)
	admin := send(h, page)
	csrf := documentCSRF(t, admin)
	if admin.Code != http.StatusOK || strings.Contains(admin.Body.String(), session.Value) {
		t.Fatal("authenticated administration page disclosed the session token or failed to render")
	}

	second, err := store.Login(t.Context(), core.LoginCommand{Email: "admin@example.com", Password: "valid-test-password"})
	if err != nil {
		t.Fatal(err)
	}
	replay := formRequest("/logout", url.Values{csrfField: {csrf}})
	replay.AddCookie(&http.Cookie{Name: sessionCookie, Value: second.Token})
	if rec := send(h, replay); rec.Code != http.StatusForbidden {
		t.Fatalf("other session accepted a stolen CSRF value: %d", rec.Code)
	}
	getLogout := fixtureRequest(http.MethodGet, "/logout", nil)
	getLogout.AddCookie(session)
	if rec := send(h, getLogout); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout returned %d", rec.Code)
	}
	out := formRequest("/logout", url.Values{csrfField: {csrf}})
	out.AddCookie(session)
	logout := send(h, out)
	if logout.Code != http.StatusSeeOther || logout.Header().Get("Location") != "/login" ||
		findCookie(t, logout, sessionCookie).MaxAge != -1 {
		t.Fatalf("logout returned %d or did not clear the session", logout.Code)
	}
	if _, _, err := store.AuthenticateSession(t.Context(), session.Value); !errors.Is(err, core.ErrSessionNotFound) {
		t.Fatal("logout did not revoke the server-side session")
	}
	if _, _, err := store.AuthenticateSession(t.Context(), second.Token); err != nil {
		t.Fatal("logout revoked another session")
	}
	if rec := send(h, page); rec.Code != http.StatusSeeOther {
		t.Fatalf("revoked session replay returned %d", rec.Code)
	}

	for _, text := range []string{bad.Body.String(), wrongPassword.Body.String(), journalOutput.String()} {
		for _, secret := range []string{privateEmail, privatePassword, privateQuery, loginNonce.Value,
			session.Value, second.Token, csrf, "valid-test-password", "admin@example.com"} {
			if strings.Contains(text, secret) {
				t.Fatal("response or journal disclosed a confidential value")
			}
		}
	}
	if strings.Contains(journalOutput.String(), loginCSRF) {
		t.Fatal("journal disclosed the pre-login CSRF token")
	}
	decoder := json.NewDecoder(&journalOutput)
	seenLogin, seenLogout, seenFailure := false, false, false
	for {
		var event struct {
			Actor  string         `json:"actor"`
			Time   time.Time      `json:"occurred_at"`
			Target access.Object  `json:"target"`
			Action journal.Action `json:"action"`
			Result journal.Result `json:"result"`
		}
		err := decoder.Decode(&event)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if event.Actor == "" || event.Time.IsZero() || event.Target.Kind == "" || event.Action == "" || event.Result == "" {
			t.Fatalf("incomplete structured journal event: %+v", event)
		}
		if event.Target.Kind == access.Session {
			seenLogin = seenLogin || event.Action == journal.SignIn && event.Result == journal.Succeeded && event.Actor == string(second.User.ID)
			seenLogout = seenLogout || event.Action == journal.SignOut && event.Result == journal.Succeeded && event.Actor == string(second.User.ID)
			seenFailure = seenFailure || event.Action == journal.SignIn && event.Result == journal.InvalidLogin && event.Actor == "anonymous"
		}
	}
	if !seenLogin || !seenLogout || !seenFailure {
		t.Fatalf("missing structured login/logout/failure event: %t/%t/%t", seenLogin, seenLogout, seenFailure)
	}
}

func TestSectionRolesAndObjectGrants(t *testing.T) {
	grants, err := access.ParseGrants(`{"reader-id":[{"kind":"zones","id":"internal/IN/example."}],"other-reader-id":[{"kind":"configuration"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{BaseURL: "http://127.0.0.1:8080", ReadGrants: grants}
	h, err := NewHandler(cfg, sampleSessions, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, token, path string
		want              int
	}{
		{"reader overview", readerToken, "/", http.StatusOK},
		{"reader status", readerToken, "/operations", http.StatusOK},
		{"reader granted category", readerToken, "/zones", http.StatusOK},
		{"reader denied configuration", readerToken, "/configuration", http.StatusForbidden},
		{"reader denied administration", readerToken, "/administration", http.StatusForbidden},
		{"grant confined to account", "other-reader", "/zones", http.StatusForbidden},
		{"unknown role", "unknown-role", "/", http.StatusForbidden},
		{"admin all", adminToken, "/administration", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := fixtureRequest(http.MethodGet, tc.path, nil)
			addFixtureSession(req, tc.token)
			rec := send(h, req)
			if rec.Code != tc.want {
				t.Fatalf("%s returned %d, want %d", tc.path, rec.Code, tc.want)
			}
			if tc.token == readerToken && tc.path == "/" {
				for _, hidden := range []string{`href="/administration"`, `href="/configuration"`} {
					if strings.Contains(rec.Body.String(), hidden) {
						t.Errorf("reader homepage exposes %s", hidden)
					}
				}
				if !strings.Contains(rec.Body.String(), `href="/zones"`) {
					t.Error("reader homepage omits granted zones")
				}
			}
		})
	}

	app, err := newHandler(cfg, sampleSessions, discardEvents)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		token  string
		target access.Object
		want   int
	}{
		{readerToken, access.Object{Kind: access.Zones, ID: "internal/IN/example."}, http.StatusNoContent},
		{readerToken, access.Object{Kind: access.Zones, ID: "external/IN/example."}, http.StatusForbidden},
		{readerToken, access.Object{Kind: access.Zones, ID: "internal/CH/example."}, http.StatusForbidden},
		{"other-reader", access.Object{Kind: access.Configuration, ID: "/etc/bind/named.conf"}, http.StatusForbidden},
		{adminToken, access.Object{Kind: access.Zones, ID: "external/IN/example."}, http.StatusNoContent},
	} {
		req := fixtureRequest(http.MethodGet, "/object", nil)
		addFixtureSession(req, tc.token)
		handler := app.authorize(endpoint{
			rule: access.Rule{Permission: access.Read, Object: tc.target}, action: journal.ViewPage,
		}, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
		if rec := send(handler, req); rec.Code != tc.want {
			t.Errorf("%s reading %+v returned %d, want %d", tc.token, tc.target, rec.Code, tc.want)
		}
	}
}

func TestOperationCSRFForFormsAndDatastar(t *testing.T) {
	app, err := newHandler(Config{BaseURL: "http://127.0.0.1:8080"}, sampleSessions, discardEvents)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /operations/example", app.authorize(endpoint{
		rule:   access.Rule{Permission: access.Operate, Object: access.Object{Kind: access.Operations}},
		action: "operations.test", maxBody: 4096,
	}, func(w http.ResponseWriter, r *http.Request) {
		if datastar.IsRequest(r) {
			err := datastar.WritePatch(w, r, http.StatusOK, "operation-result", templ.Raw(`<p id="operation-result">ok</p>`))
			if err != nil {
				t.Error(err)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))

	token := app.csrfToken("session", adminToken)
	for _, tc := range []struct {
		name                              string
		session                           string
		form, query, header, origin, site string
		datastar                          bool
		want                              int
	}{
		{name: "unauthenticated", datastar: true, want: http.StatusUnauthorized},
		{name: "reader", session: readerToken, header: app.csrfToken("session", readerToken), want: http.StatusForbidden},
		{name: "admin with no token", session: adminToken, want: http.StatusForbidden},
		{name: "Datastar without token", session: adminToken, datastar: true, site: "same-origin", want: http.StatusForbidden},
		{name: "token only in URL", session: adminToken, query: "?csrf=" + token, want: http.StatusForbidden},
		{name: "cross-site form", session: adminToken, form: token, site: "cross-site", want: http.StatusForbidden},
		{name: "cross-scheme origin", session: adminToken, header: token, origin: "https://127.0.0.1:8080", datastar: true, want: http.StatusForbidden},
		{name: "HTML form with token", session: adminToken, form: token, origin: "http://127.0.0.1:8080", want: http.StatusNoContent},
		{name: "Datastar with header", session: adminToken, header: token, datastar: true, want: http.StatusOK},
		{name: "Datastar with form token", session: adminToken, form: token, datastar: true, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{}
			if tc.form != "" {
				form.Set(csrfField, tc.form)
			}
			r := formRequest("/operations/example"+tc.query, form)
			if tc.session != "" {
				addFixtureSession(r, tc.session)
			}
			if tc.header != "" {
				r.Header.Set(csrfHeader, tc.header)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			if tc.site != "" {
				r.Header.Set("Sec-Fetch-Site", tc.site)
			}
			if tc.datastar {
				r.Header.Set(datastar.RequestHeader, "true")
			}
			rec := send(mux, r)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusOK && rec.Header().Get("Datastar-Selector") != "#operation-result" {
				t.Fatal("valid Datastar operation missed its adapter response")
			}
		})
	}
}

func TestHTTPSProxyTrust(t *testing.T) {
	h, err := NewHandler(Config{
		BaseURL: "https://admin.example.com", TrustedProxy: netip.MustParseAddr("192.0.2.3"),
	}, sampleSessions, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, host, peer string
		proto            []string
		want             int
	}{
		{"configured proxy", "admin.example.com", "192.0.2.3:1234", []string{"https"}, http.StatusOK},
		{"configured IPv4 proxy over mapped address", "admin.example.com", "[::ffff:192.0.2.3]:1234", []string{"https"}, http.StatusOK},
		{"untrusted peer", "admin.example.com", "192.0.2.4:1234", []string{"https"}, http.StatusForbidden},
		{"untrusted loopback peer", "admin.example.com", "127.0.0.1:1234", []string{"https"}, http.StatusForbidden},
		{"unexpected host", "other.example.com", "192.0.2.3:1234", []string{"https"}, http.StatusForbidden},
		{"missing protocol", "admin.example.com", "192.0.2.3:1234", nil, http.StatusForbidden},
		{"cleartext public request", "admin.example.com", "192.0.2.3:1234", []string{"http"}, http.StatusForbidden},
		{"duplicate protocol", "admin.example.com", "192.0.2.3:1234", []string{"https", "http"}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := fixtureRequest(http.MethodGet, "/login", nil)
			req.RemoteAddr, req.Host = tc.peer, tc.host
			req.Header["X-Forwarded-Proto"] = tc.proto
			req.Header.Set("Forwarded", "proto=https;host=admin.example.com")
			req.Header.Set("X-Forwarded-For", "192.0.2.3")
			rec := send(h, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusOK {
				cookie := findCookie(t, rec, "__Host-"+loginCookie)
				if !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" ||
					cookie.SameSite != http.SameSiteLaxMode {
					t.Fatal("trusted HTTPS login has unexpected cookie attributes")
				}
			} else if rec.Header().Get("Set-Cookie") != "" {
				t.Fatal("rejected transport received an account cookie")
			}
		})
	}

	local := mustHandler(t, "http://127.0.0.1:8080")
	req := fixtureRequest(http.MethodGet, "/login", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	if cookie := findCookie(t, send(local, req), loginCookie); cookie.Secure {
		t.Fatal("unconfigured forwarding header affected the local login cookie")
	}
	req.Host = "other.example.com"
	if rec := send(local, req); rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback Host received %d from the local handler", rec.Code)
	}
	req.Host, req.RemoteAddr = "127.0.0.1:8080", "192.0.2.3:1234"
	if rec := send(local, req); rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback peer received %d from the local handler", rec.Code)
	}
}

func TestProxyAndListenConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		ok   bool
	}{
		{"IPv6 Loopback", map[string]string{"ADDR": "[::1]:8080", "BASE_URL": "http://[::1]:8080"}, true},
		{"wildcard without proxy", map[string]string{"ADDR": ":8080"}, false},
		{"network HTTP origin", map[string]string{"BASE_URL": "http://admin.example.com"}, false},
		{"HTTPS without trusted proxy", map[string]string{"BASE_URL": "https://admin.example.com"}, false},
		{"HTTP with trusted proxy", map[string]string{"BIND_ADMIN_TRUSTED_PROXY": "127.0.0.1"}, false},
		{"proxy hostname instead of IP", map[string]string{"BASE_URL": "https://admin.example.com", "BIND_ADMIN_TRUSTED_PROXY": "proxy.example.com"}, false},
		{"proxy with network listener", map[string]string{"ADDR": ":8080", "BASE_URL": "https://admin.example.com", "BIND_ADMIN_TRUSTED_PROXY": "192.0.2.3"}, true},
		{"unrecognized read grant kind", map[string]string{"BIND_ADMIN_READ_GRANTS": `{"reader":[{"kind":"administration"}]}`}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ConfigFromEnv(func(name string) string { return tc.env[name] })
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected configuration result: %v", err)
			}
		})
	}
}

type failingLoginStore struct {
	fixtureSessions
	err error
}

func (s failingLoginStore) Login(context.Context, core.LoginCommand) (core.AuthResult, error) {
	return core.AuthResult{}, s.err
}

func TestAccountBackendFailureRedaction(t *testing.T) {
	const confidential = "postgres://operator:private-connection-value@host/accounts"
	var output bytes.Buffer
	record := journal.NewRecorder(slog.New(slog.NewJSONHandler(&output, nil)))
	h, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080"}, failingLoginStore{err: errors.New(confidential)}, record, nil)
	if err != nil {
		t.Fatal(err)
	}
	page := send(h, fixtureRequest(http.MethodGet, "/login", nil))
	req := formRequest("/login", url.Values{
		"email": {"admin@example.com"}, "password": {"test-password"}, csrfField: {documentCSRF(t, page)},
	})
	req.AddCookie(findCookie(t, page, loginCookie))
	failure := send(h, req)
	if failure.Code != http.StatusServiceUnavailable || !strings.Contains(failure.Body.String(), "The account service is temporarily unavailable.") {
		t.Fatal("unexpected response to an account backend failure")
	}
	if strings.Contains(failure.Body.String(), confidential) || strings.Contains(output.String(), confidential) ||
		!strings.Contains(output.String(), `"result":"failed"`) {
		t.Fatal("account backend failure disclosed its cause or was omitted from the journal")
	}
}
