package accounts

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/deicod/auth/core"
	authsqlite "github.com/deicod/auth/sqlite"
	"github.com/deicod/auth/sqlite/models"
	"github.com/deicod/auth/sqlite/repos"
	"github.com/dlukt/bind-admin/internal/appconfig"
)

func openSQLite(ctx context.Context, stateDir string) (*Store, error) {
	dsn, err := appconfig.SQLiteDatabase(stateDir)
	if err != nil {
		return nil, err
	}
	cfg := authsqlite.DefaultConfig()
	cfg.DSN = dsn.String()
	cfg.MaxOpenConns = 1
	cfg.MaxIdleConns = 1
	service, err := authsqlite.NewService(ctx, authsqlite.ServiceConfig{Sqlite: cfg})
	if err != nil {
		return nil, fmt.Errorf("open SQLite accounts: %w", err)
	}
	return &Store{
		accountService:     service,
		accountTransaction: sqliteAccountTransaction(service),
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
		_, err := insertSQLiteUser(ctx, tx, user)
		return err
	})
}

func insertSQLiteUser(ctx context.Context, tx *sql.Tx, user core.User) (core.UserPublic, error) {
	row, err := repos.NewUserRepositoryWithDB(tx, 0).Create(ctx, repos.CreateUserParams{
		Email:        user.Email,
		Username:     user.Username,
		PasswordHash: user.PasswordHash,
		Role:         string(user.Role),
		IsVerified:   user.IsVerified,
		CreatedAt:    user.CreatedAt,
		UpdatedAt:    user.UpdatedAt,
		VerifiedAt:   user.VerifiedAt,
	})
	if err != nil {
		return core.UserPublic{}, err
	}
	return core.NewUserPublic(models.UserToCore(row)), nil
}
