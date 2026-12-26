package accounts

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/deicod/auth/core"
	authsqlite "github.com/deicod/auth/sqlite"
	"github.com/deicod/auth/sqlite/models"
	"github.com/deicod/auth/sqlite/repos"
)

var ErrAdminExists = errors.New("an administrator already exists")

// BootstrapAdmin creates a verified local administrator if there is none.
func (s *Store) BootstrapAdmin(ctx context.Context, email, username, password string) error {
	user, err := prepareCredentials(ctx, core.RegisterCommand{
		Email: email, Username: username, Password: password,
	})
	if err != nil {
		return err
	}
	user.Role = core.RoleAdmin
	markVerified(&user)
	return s.createFirstAdmin(ctx, user)
}

func prepareCredentials(ctx context.Context, cmd core.RegisterCommand) (core.User, error) {
	if len(cmd.Password) > 1024 {
		return core.User{}, core.ErrInvalidInput
	}

	// Auth's registration API validates and hashes credentials and also creates a
	// verification token and session. Use an isolated in-memory store so only the
	// validated account can be written to the installation's database.
	dsn := "file:bind-admin-credentials-" + rand.Text() + "?mode=memory&cache=shared"
	cfg := authsqlite.Config{DSN: dsn, MaxOpenConns: 1, MaxIdleConns: 1}
	service, err := authsqlite.NewService(ctx, authsqlite.ServiceConfig{Sqlite: cfg})
	if err != nil {
		return core.User{}, fmt.Errorf("initialize account credentials: %w", err)
	}
	defer service.Close(ctx)
	registration, err := service.Register(ctx, cmd)
	if err != nil {
		return core.User{}, fmt.Errorf("register account credentials: %w", err)
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return core.User{}, fmt.Errorf("read account credentials: %w", err)
	}
	defer db.Close()
	row, err := repos.NewUserRepository(db, 0).FindByID(ctx, string(registration.User.ID))
	if err != nil {
		return core.User{}, fmt.Errorf("read account credentials: %w", err)
	}

	return models.UserToCore(row), nil
}

func markVerified(user *core.User) {
	now := time.Now().UTC()
	user.IsVerified = true
	user.UpdatedAt = now
	user.VerifiedAt = &now
}
