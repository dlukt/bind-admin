//go:build e2e

package e2e

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/appconfig"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/jackc/pgx/v5"
)

const (
	testAdministratorEmail    = "admin@example.com"
	testAdministratorPassword = "test-binary-password"
)

func TestProductionBinary(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		testProductionBinary(t, appconfig.DatabaseConfig{Backend: "sqlite", StateDir: t.TempDir()})
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		testProductionBinary(t, appconfig.DatabaseConfig{Backend: "postgres", PostgresDSN: postgresTestDSN(t)})
	})
}

func testProductionBinary(t *testing.T, database appconfig.DatabaseConfig) {
	t.Helper()
	bin := filepath.Join(moduleRoot(t), "bin", "server")
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("missing %s (run make build): %v", bin, err)
	}

	// The production binary listens in cleartext behind the explicitly trusted
	// proxy. The browser-facing connection uses real TLS.
	proxy := httptest.NewUnstartedServer(nil)
	t.Cleanup(proxy.Close)
	base := "https://" + proxy.Listener.Addr().String()

	env := append(os.Environ(),
		"ADDR=127.0.0.1:0",
		"BASE_URL="+base,
		"BIND_ADMIN_TRUSTED_PROXY=127.0.0.1",
		"BIND_ADMIN_READ_GRANTS=",
		"BIND_ADMIN_AUTH_BACKEND="+database.Backend,
		"BIND_ADMIN_STATE_DIR="+database.StateDir,
		"BIND_ADMIN_POSTGRES_DSN="+database.PostgresDSN,
	)
	bootstrap := exec.CommandContext(t.Context(), bin, "bootstrap-admin", "--email", testAdministratorEmail, "--username", "admin")
	bootstrap.Env = env
	bootstrap.Stdin = strings.NewReader(testAdministratorPassword + "\n")
	if out, err := bootstrap.CombinedOutput(); err != nil || string(out) != "Administrator created.\n" {
		t.Fatalf("bootstrap administrator returned %v", err)
	}
	db := openJournalTestDB(t, database)
	var admin core.ID
	if err := db.QueryRowContext(t.Context(), "SELECT CAST(id AS TEXT) FROM users").Scan(&admin); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "SELECT version_id FROM bind_admin_schema_version"); err == nil {
		t.Fatal("expected an account-only database before server startup")
	}

	cmd := exec.Command(bin)
	cmd.Env = env
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	addr := waitForListen(t, stdout, stderr)
	backend, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	proxy.Config.Handler = &httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) {
		req.SetURL(backend)
		req.Out.Host = req.In.Host
		req.Out.Header.Set("X-Forwarded-Proto", "https")
	}}
	proxy.StartTLS()
	client := proxy.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	direct, err := client.Get(backend.String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	direct.Body.Close()
	if direct.StatusCode != http.StatusForbidden {
		t.Fatalf("direct backend health returned %d, want 403", direct.StatusCode)
	}

	health, err := client.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer health.Body.Close()
	if health.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", health.StatusCode)
	}
	healthBody, err := io.ReadAll(health.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(healthBody) != "ok\n" {
		t.Fatalf("healthz body = %q", healthBody)
	}

	unauthenticated, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	unauthenticated.Body.Close()
	if unauthenticated.StatusCode != http.StatusSeeOther || unauthenticated.Header.Get("Location") != "/login" {
		t.Fatalf("unauthenticated home returned %d, want redirect to login", unauthenticated.StatusCode)
	}

	login, err := client.Get(base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginBody, err := io.ReadAll(login.Body)
	login.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if login.StatusCode != http.StatusOK {
		t.Fatalf("login form returned %d", login.StatusCode)
	}
	loginCSRF := csrfValue(t, loginBody)
	credentials := url.Values{"email": {testAdministratorEmail}, "password": {testAdministratorPassword}, "csrf": {loginCSRF}}
	signIn, err := client.PostForm(base+"/login", credentials)
	if err != nil {
		t.Fatal(err)
	}
	signIn.Body.Close()
	if signIn.StatusCode != http.StatusSeeOther || signIn.Header.Get("Location") != "/" {
		t.Fatalf("login returned %d, want redirect to overview", signIn.StatusCode)
	}
	var session *http.Cookie
	for _, cookie := range signIn.Cookies() {
		if cookie.Name == "__Host-bind_admin_session" {
			session = cookie
		}
	}
	if session == nil || !session.Secure || !session.HttpOnly || session.Domain != "" ||
		session.Path != "/" || session.SameSite != http.SameSiteLaxMode {
		t.Fatal("HTTPS login omitted the expected session cookie attributes")
	}

	home, err := client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer home.Body.Close()
	homeBody, err := io.ReadAll(home.Body)
	if err != nil {
		t.Fatal(err)
	}
	html := string(homeBody)
	if home.StatusCode != http.StatusOK || !strings.Contains(html, "<h1>Overview</h1>") {
		t.Fatalf("home status=%d body=%s", home.StatusCode, html)
	}
	if !strings.Contains(html, `href="`+base+`/"`) {
		t.Fatal("binary did not emit the configured canonical URL")
	}
	if strings.Contains(strings.ToLower(html), "unpkg.com") || strings.Contains(html, "jsdelivr") {
		t.Fatalf("binary HTML references a CDN: %s", html)
	}
	csp := home.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'nonce-") ||
		strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("binary must serve Core under strict nonce CSP: %q", csp)
	}

	for _, path := range []string{
		"/assets/css/tokens.css",
		"/assets/css/app.css",
		"/assets/css/ui.css",
		"/assets/js/datastar.js",
	} {
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("%s status=%d len=%d", path, res.StatusCode, len(body))
		}
		if !strings.Contains(html, path) {
			t.Fatalf("home HTML does not reference %s", path)
		}
		if path == "/assets/js/datastar.js" {
			sum := sha256.Sum256(body)
			if got := hex.EncodeToString(sum[:]); got != datastar.ClientBundleSHA256 {
				t.Fatalf("binary Core checksum = %s, want pinned %s", got, datastar.ClientBundleSHA256)
			}
		}
	}
	const marker = `src="/assets/js/shadcn-templ-`
	start := strings.Index(html, marker)
	if start < 0 {
		t.Fatal("binary HTML does not reference the behavior script")
	}
	rest := html[start+len(`src="`):]
	end := strings.Index(rest, `"`)
	if end < 0 {
		t.Fatal("malformed behavior script src")
	}
	script, err := client.Get(base + rest[:end])
	if err != nil {
		t.Fatal(err)
	}
	scriptBody, err := io.ReadAll(script.Body)
	script.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if script.StatusCode != http.StatusOK || len(scriptBody) == 0 {
		t.Fatalf("behavior script status=%d len=%d", script.StatusCode, len(scriptBody))
	}

	signOut, err := client.PostForm(base+"/logout", url.Values{"csrf": {csrfValue(t, homeBody)}})
	if err != nil {
		t.Fatal(err)
	}
	signOut.Body.Close()
	if signOut.StatusCode != http.StatusSeeOther || signOut.Header.Get("Location") != "/login" {
		t.Fatalf("logout returned %d, want redirect to login", signOut.StatusCode)
	}
	cleared := false
	for _, cookie := range signOut.Cookies() {
		if cookie.Name == session.Name && cookie.MaxAge < 0 && cookie.Secure {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("logout did not remove the HTTPS session cookie")
	}

	// Replay the old cookie without the jar to verify server-side revocation.
	client.Jar = nil
	replay, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	replay.AddCookie(session)
	replayed, err := client.Do(replay)
	if err != nil {
		t.Fatal(err)
	}
	replayed.Body.Close()
	if replayed.StatusCode != http.StatusSeeOther || replayed.Header.Get("Location") != "/login" {
		t.Fatalf("revoked session replay returned %d", replayed.StatusCode)
	}

	assertJournalVersion(t, db)
	requireJournalEvents(t, db, []journal.Event{
		{Actor: admin, Target: access.Object{Kind: access.Session}, Action: journal.SignIn, Result: journal.Succeeded},
		{Actor: admin, Target: access.Object{Kind: access.Session}, Action: journal.SignOut, Result: journal.Succeeded},
		{Target: access.Object{Kind: access.Overview}, Action: journal.ViewPage, Result: journal.Unauthenticated},
	})
	t.Run("Administration", func(t *testing.T) {
		testProductionAdministration(t, base, db, client.Transport)
	})
}

var csrfInput = regexp.MustCompile(`name="csrf" value="([A-Za-z0-9_-]+)"`)

func csrfValue(t *testing.T, body []byte) string {
	t.Helper()
	match := csrfInput.FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("expected a CSRF value in the document")
	}
	return string(match[1])
}

func postgresTestDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("BIND_ADMIN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set BIND_ADMIN_TEST_POSTGRES_DSN to run PostgreSQL 19+ integration")
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("BIND_ADMIN_TEST_POSTGRES_DSN must be a PostgreSQL URL")
	}
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal("cannot connect using BIND_ADMIN_TEST_POSTGRES_DSN")
	}
	schema := "bind_admin_http_test_" + strings.ToLower(rand.Text())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(t.Context(), "CREATE SCHEMA "+quoted); err != nil {
		_ = conn.Close(t.Context())
		t.Fatal("could not create the PostgreSQL end-to-end test schema")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+quoted+" CASCADE"); err != nil {
			t.Error("could not remove the PostgreSQL end-to-end test schema")
		}
	})
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	return u.String()
}

func waitForListen(t *testing.T, stdout io.Reader, stderr io.Reader) string {
	t.Helper()
	errCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(stderr)
		if len(b) > 0 {
			errCh <- string(b)
		}
	}()
	type result struct {
		addr string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "listening on ") {
				ch <- result{addr: strings.TrimPrefix(line, "listening on ")}
				return
			}
		}
		ch <- result{err: sc.Err()}
	}()
	select {
	case res := <-ch:
		if res.err != nil || res.addr == "" {
			t.Fatalf("server did not report a listen address: %v", res.err)
		}
		return res.addr
	case <-time.After(10 * time.Second):
		select {
		case msg := <-errCh:
			t.Fatalf("timed out waiting for listen; stderr: %s", msg)
		default:
			t.Fatal("timed out waiting for listen")
		}
	}
	return ""
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
