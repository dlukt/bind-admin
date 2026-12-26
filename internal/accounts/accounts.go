// Package accounts opens the installation's local account and session store.
package accounts

import (
	"context"
	"fmt"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/appconfig"
)

type Config = appconfig.DatabaseConfig

func ConfigFromEnv(getenv func(string) string) Config {
	return appconfig.DatabaseFromEnv(getenv)
}

type accountService interface {
	Login(context.Context, core.LoginCommand) (core.AuthResult, error)
	VerifyPassword(context.Context, core.ID, string) error
	AuthenticateSession(context.Context, string) (core.UserPublic, core.SessionPublic, error)
	Logout(context.Context, string) error
	Close(context.Context) error
}

// Store provides password and session operations backed by deicod/auth.
type Store struct {
	accountService
	createFirstAdmin   func(context.Context, core.User) error
	accountTransaction func(context.Context, bool, func(context.Context, managementTransaction) error) error
}

// Open connects to the configured database and applies the auth migrations.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	switch cfg.Backend {
	case "", "sqlite":
		return openSQLite(ctx, cfg.StateDir)
	case "postgres":
		return openPostgres(ctx, cfg.PostgresDSN)
	default:
		return nil, fmt.Errorf("BIND_ADMIN_AUTH_BACKEND must be sqlite or postgres")
	}
}
