package accounts_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/jackc/pgx/v5"
)

func TestSQLiteAccounts(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state ?#")
	cfg := accounts.ConfigFromEnv(func(name string) string {
		if name == "BIND_ADMIN_STATE_DIR" {
			return stateDir
		}
		return ""
	})
	testAccounts(t, cfg)

	info, err := os.Stat(filepath.Join(stateDir, "accounts.sqlite3"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("account database permissions = %o, want no group or other access", info.Mode().Perm())
	}
}

func TestPostgresAccounts(t *testing.T) {
	testAccounts(t, accounts.Config{Backend: "postgres", PostgresDSN: postgresTestSchema(t)})
}

func TestPostgresDSNErrorDoesNotDisclosePassword(t *testing.T) {
	const password = "postgres-private-password"
	_, err := accounts.Open(t.Context(), accounts.Config{
		Backend:     "postgres",
		PostgresDSN: "postgres://admin:" + password + "@%invalid/bind_admin",
	})
	if err == nil || !strings.Contains(err.Error(), "BIND_ADMIN_POSTGRES_DSN") {
		t.Fatal("expected an invalid DSN error")
	}
	if strings.Contains(err.Error(), password) {
		t.Fatal("DSN error disclosed the database password")
	}
}

func testAccounts(t *testing.T, cfg accounts.Config) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Two independent opens exercise migration and bootstrap across connections.
	type openResult struct {
		store *accounts.Store
		err   error
	}
	opened := make(chan openResult, 2)
	for range 2 {
		go func() {
			store, err := accounts.Open(ctx, cfg)
			opened <- openResult{store: store, err: err}
		}()
	}
	var stores []*accounts.Store
	for range 2 {
		result := <-opened
		if result.err != nil {
			t.Error(result.err)
			continue
		}
		stores = append(stores, result.store)
		t.Cleanup(func() { _ = result.store.Close(context.Background()) })
	}
	if t.Failed() {
		t.FailNow()
	}

	store := stores[0]
	if err := store.BootstrapAdmin(ctx, "invalid", "admin", "valid-test-password"); !errors.Is(err, core.ErrInvalidInput) {
		t.Fatalf("invalid registration returned %v", err)
	}

	type bootstrapResult struct {
		index int
		err   error
	}
	credentials := []core.LoginCommand{
		{Email: "first@example.com", Password: "first-test-password"},
		{Email: "second@example.com", Password: "second-test-password"},
	}
	usernames := []string{"first-admin", "second-admin"}
	bootstrapped := make(chan bootstrapResult, 2)
	for i, store := range stores {
		go func() {
			cmd := credentials[i]
			err := store.BootstrapAdmin(ctx, cmd.Email, usernames[i], cmd.Password)
			bootstrapped <- bootstrapResult{index: i, err: err}
		}()
	}
	winner, successes := -1, 0
	for range 2 {
		result := <-bootstrapped
		switch {
		case result.err == nil:
			winner = result.index
			successes++
		case errors.Is(result.err, accounts.ErrAdminExists):
		default:
			t.Errorf("unexpected bootstrap error: %v", result.err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful bootstrap attempts = %d, want 1", successes)
	}
	if _, err := store.Login(ctx, credentials[1-winner]); !errors.Is(err, core.ErrInvalidCredentials) {
		t.Fatalf("rejected bootstrap created an account (login error: %v)", err)
	}

	cmd := credentials[winner]
	if _, err := store.Login(ctx, core.LoginCommand{Email: cmd.Email, Password: "incorrect-password"}); !errors.Is(err, core.ErrInvalidCredentials) {
		t.Fatalf("incorrect password returned %v", err)
	}
	login, err := store.Login(ctx, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if login.User.Role != core.RoleAdmin || !login.User.IsVerified || login.User.VerifiedAt == nil || login.User.Username != usernames[winner] {
		t.Fatalf("unexpected first administrator: %+v", login.User)
	}
	if err := store.VerifyPassword(ctx, login.User.ID, cmd.Password); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifyPassword(ctx, login.User.ID, "incorrect-password"); !errors.Is(err, core.ErrInvalidCredentials) {
		t.Fatalf("incorrect password verification returned %v", err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatal(err)
	}

	reopened, err := accounts.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close(context.Background()) })
	user, session, err := reopened.AuthenticateSession(ctx, login.Token)
	if err != nil || user.ID != login.User.ID || session.ID != login.Session.ID {
		t.Fatalf("session after reopening: user=%+v session=%+v error=%v", user, session, err)
	}
	if err := reopened.Logout(ctx, login.Token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := reopened.AuthenticateSession(ctx, login.Token); !errors.Is(err, core.ErrSessionNotFound) {
		t.Fatalf("revoked session returned %v", err)
	}
}

func postgresTestSchema(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("BIND_ADMIN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set BIND_ADMIN_TEST_POSTGRES_DSN to run PostgreSQL 19+ integration")
	}
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		t.Fatal("BIND_ADMIN_TEST_POSTGRES_DSN must be a PostgreSQL URL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("cannot connect using BIND_ADMIN_TEST_POSTGRES_DSN")
	}
	schema := "bind_admin_test_" + strings.ToLower(rand.Text())
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		_ = conn.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA IF EXISTS "+quoted+" CASCADE"); err != nil {
			t.Errorf("remove PostgreSQL test schema: %v", err)
		}
	})
	query := u.Query()
	query.Set("search_path", schema)
	u.RawQuery = query.Encode()
	return u.String()
}
