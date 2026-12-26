package accounts

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	"github.com/deicod/auth/core"
	authsqlite "github.com/deicod/auth/sqlite"
	"github.com/deicod/auth/sqlite/repos"
	"github.com/dlukt/bind-admin/internal/appconfig"
)

func openSQLite(ctx context.Context, stateDir string) (*Store, error) {
	dir, err := appconfig.StateDir(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite accounts path: %w", err)
	}
	path := filepath.Join(dir, "accounts.sqlite3")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create SQLite accounts directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		if err := file.Close(); err != nil {
			return nil, fmt.Errorf("close new SQLite accounts file: %w", err)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create SQLite accounts file: %w", err)
	}

	query := url.Values{"_pragma": {"foreign_keys(1)", "busy_timeout(5000)"}}
	dsn := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: query.Encode()}
	cfg := authsqlite.DefaultConfig()
	cfg.DSN = dsn.String()
	cfg.MaxOpenConns = 1
	cfg.MaxIdleConns = 1
	service, err := authsqlite.NewService(ctx, authsqlite.ServiceConfig{Sqlite: cfg})
	if err != nil {
		return nil, fmt.Errorf("open SQLite accounts: %w", err)
	}
	return &Store{
		accountService: service,
		createFirstAdmin: func(ctx context.Context, user core.User) error {
			return createSQLiteAdmin(ctx, service, user)
		},
	}, nil
}

func createSQLiteAdmin(ctx context.Context, service *authsqlite.Service, user core.User) error {
	// InTx reserves the database writer before checking for an administrator.
	return service.InTx(ctx, func(tx *sql.Tx, _ *authsqlite.Transaction) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = ?)`, core.RoleAdmin).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrAdminExists
		}
		_, err := repos.NewUserRepositoryWithDB(tx, 0).Create(ctx, repos.CreateUserParams{
			Email:        user.Email,
			Username:     user.Username,
			PasswordHash: user.PasswordHash,
			Role:         string(user.Role),
			IsVerified:   user.IsVerified,
			CreatedAt:    user.CreatedAt,
			UpdatedAt:    user.UpdatedAt,
			VerifiedAt:   user.VerifiedAt,
		})
		return err
	})
}
