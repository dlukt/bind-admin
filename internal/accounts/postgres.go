package accounts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/deicod/auth/core"
	authpgx "github.com/deicod/auth/pgx"
	"github.com/deicod/auth/pgx/models"
	"github.com/deicod/auth/pgx/repos"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This lock serializes auth schema initialization when the server and CLI open
// the same database at the same time.
const migrationLock int64 = 0x62696e6461646d69

func openPostgres(ctx context.Context, dsn string) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("BIND_ADMIN_POSTGRES_DSN is required for PostgreSQL accounts")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, postgresError{"invalid BIND_ADMIN_POSTGRES_DSN", err}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		return nil, postgresError{"connect to PostgreSQL accounts", err}
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Close(cleanupCtx)
	}()

	var version int
	if err := conn.QueryRow(ctx, `SELECT current_setting('server_version_num')::integer`).Scan(&version); err != nil {
		return nil, postgresError{"read the PostgreSQL server version", err}
	}
	if version < 190000 {
		return nil, fmt.Errorf("PostgreSQL 19 or newer is required for accounts (server_version_num is %d)", version)
	}

	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, postgresError{"begin PostgreSQL account schema initialization", err}
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanupCtx)
	}()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, migrationLock); err != nil {
		return nil, postgresError{"lock the PostgreSQL account schema for initialization", err}
	}

	authCfg := authpgx.DefaultConfig()
	authCfg.DSN = dsn
	service, err := authpgx.NewService(ctx, authpgx.ServiceConfig{Pgx: authCfg})
	if errors.Is(err, core.ErrUsernameExists) {
		return nil, fmt.Errorf("initialize PostgreSQL accounts: %w", err)
	}
	if err != nil {
		return nil, postgresError{"initialize the PostgreSQL account schema", err}
	}
	return &Store{
		accountService:     service,
		accountTransaction: postgresAccountTransaction(service),
		createFirstAdmin: func(ctx context.Context, user core.User) error {
			return createPostgresAdmin(ctx, service, user)
		},
	}, nil
}

func createPostgresAdmin(ctx context.Context, service *authpgx.Service, user core.User) error {
	err := service.InTx(ctx, func(tx pgx.Tx, _ *authpgx.Transaction) error {
		if err := lockPostgresUsers(ctx, tx); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE role = $1)`, core.RoleAdmin).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrAdminExists
		}
		_, err := insertPostgresUser(ctx, tx, user)
		return err
	})
	if err != nil && !errors.Is(err, ErrAdminExists) && !errors.Is(err, core.ErrEmailExists) && !errors.Is(err, core.ErrUsernameExists) {
		return postgresError{"create the first PostgreSQL administrator", err}
	}
	return err
}

// Serialize administrator checks and writes with other writers to the users table.
// Use READ COMMITTED so a transaction waiting for the lock sees the last writer.
func lockPostgresUsers(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SET TRANSACTION ISOLATION LEVEL READ COMMITTED`); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`)
	return err
}

func insertPostgresUser(ctx context.Context, tx pgx.Tx, user core.User) (core.UserPublic, error) {
	row, err := repos.NewUserRepositoryWithDB(tx, 0).Create(ctx, models.User{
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

// Driver errors can include connection settings and values from SQL statements.
// Keep those details out of the process's error output.
type postgresError struct {
	message string
	cause   error
}

func (e postgresError) Error() string { return e.message }
func (e postgresError) Unwrap() error { return e.cause }
