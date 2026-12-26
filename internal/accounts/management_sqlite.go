package accounts

import (
	"context"
	"database/sql"

	"github.com/deicod/auth/core"
	authsqlite "github.com/deicod/auth/sqlite"
	"github.com/deicod/auth/sqlite/repos"
)

func sqliteAccountTransaction(service *authsqlite.Service) func(context.Context, bool, func(context.Context, managementTransaction) error) error {
	return func(ctx context.Context, _ bool, run func(context.Context, managementTransaction) error) error {
		// SQLite's auth transaction reserves the writer before the actor or target is read.
		return service.InTx(ctx, func(tx *sql.Tx, auth *authsqlite.Transaction) error {
			return run(ctx, managementTransaction{
				Transaction: auth,
				queryRow: func(query string, args ...any) rowScanner {
					return tx.QueryRowContext(ctx, query, args...)
				},
				exec: func(query string, args ...any) error {
					_, err := tx.ExecContext(ctx, query, args...)
					return err
				},
				createUser: func(user core.User) (core.UserPublic, error) {
					return insertSQLiteUser(ctx, tx, user)
				},
				listUsers: func() ([]ManagedUser, error) {
					rows, err := tx.QueryContext(ctx, listUsersPrefix+`julianday(s.expires_at) > julianday('now')`+listUsersSuffix)
					if err != nil {
						return nil, err
					}
					defer rows.Close()
					return scanUsers(rows)
				},
				insertVerification: func(token core.VerificationToken) error {
					_, err := repos.NewVerificationRepositoryWithDB(tx, 0).Create(ctx, repos.CreateVerificationParams{
						UserID: string(token.UserID), TokenHash: token.TokenHash, CreatedAt: token.CreatedAt, ExpiresAt: token.ExpiresAt,
					})
					return err
				},
			})
		})
	}
}
