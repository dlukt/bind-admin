package accounts_test

import (
	"context"
	"errors"
	"testing"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/accounts"
)

func TestConcurrentAdministratorDemotion(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		testConcurrentDemotion(t, accounts.Config{StateDir: t.TempDir()})
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		testConcurrentDemotion(t, accounts.Config{Backend: "postgres", PostgresDSN: postgresTestSchema(t)})
	})
}

func testConcurrentDemotion(t *testing.T, cfg accounts.Config) {
	t.Helper()
	open := func() *accounts.Store {
		t.Helper()
		store, err := accounts.Open(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close(context.Background()) })
		return store
	}
	first, second := open(), open()
	if err := first.BootstrapAdmin(t.Context(), "first@example.com", "first", "first-admin-password"); err != nil {
		t.Fatal(err)
	}
	login, err := first.Login(t.Context(), core.LoginCommand{Email: "first@example.com", Password: "first-admin-password"})
	if err != nil {
		t.Fatal(err)
	}
	firstID := login.User.ID
	user, err := first.CreateUser(t.Context(), firstID, accounts.NewUser{
		Email: "second@example.com", Username: "second", Password: "second-admin-password", Role: core.RoleAdmin,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	type attempt struct {
		id  core.ID
		err error
	}
	results := make(chan attempt, 2)
	demote := func(store *accounts.Store, id core.ID) {
		<-start
		_, err := store.UpdateUserRole(t.Context(), id, id, core.RoleUser)
		results <- attempt{id: id, err: err}
	}
	go demote(first, firstID)
	go demote(second, user.ID)
	close(start)

	var remaining core.ID
	successes := 0
	for range 2 {
		res := <-results
		switch {
		case res.err == nil:
			successes++
		case errors.Is(res.err, accounts.ErrLastAdministrator):
			remaining = res.id
		default:
			t.Errorf("unexpected demotion error: %v", res.err)
		}
	}
	if successes != 1 || remaining == "" {
		t.Fatalf("got %d successful demotions, want one with one remaining administrator", successes)
	}
	listed, err := first.ListUsers(t.Context(), remaining)
	if err != nil {
		t.Fatal(err)
	}
	admins := 0
	for _, account := range listed {
		if account.Role == core.RoleAdmin && account.IsVerified {
			admins++
		}
	}
	if admins != 1 {
		t.Fatalf("active administrators = %d, want 1", admins)
	}
}
