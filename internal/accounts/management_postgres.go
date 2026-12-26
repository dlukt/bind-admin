package accounts

import (
	"context"

	"github.com/deicod/auth/core"
	authpgx "github.com/deicod/auth/pgx"
	"github.com/deicod/auth/pgx/models"
	"github.com/deicod/auth/pgx/repos"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func postgresAccountTransaction(service *authpgx.Service) func(context.Context, bool, func(context.Context, managementTransaction) error) error {
	return func(ctx context.Context, write bool, run func(context.Context, managementTransaction) error) error {
		return service.InTx(ctx, func(tx pgx.Tx, auth *authpgx.Transaction) error {
			if write {
				if err := lockPostgresUsers(ctx, tx); err != nil {
					return err
				}
			}
			return run(ctx, managementTransaction{
				Transaction: auth,
				queryRow: func(query string, args ...any) rowScanner {
					return tx.QueryRow(ctx, query, args...)
				},
				exec: func(query string, args ...any) error {
					_, err := tx.Exec(ctx, query, args...)
					return err
				},
				createUser: func(user core.User) (core.UserPublic, error) {
					return insertPostgresUser(ctx, tx, user)
				},
				listUsers: func() ([]ManagedUser, error) {
					rows, err := tx.Query(ctx, listUsersPrefix+`s.expires_at > CURRENT_TIMESTAMP`+listUsersSuffix)
					if err != nil {
						return nil, err
					}
					defer rows.Close()
					return scanUsers(rows)
				},
				insertVerification: func(token core.VerificationToken) error {
					id, err := uuid.Parse(string(token.UserID))
					if err != nil {
						return err
					}
					_, err = repos.NewVerificationRepositoryWithDB(tx, 0).Create(ctx, models.VerificationToken{
						UserID: id, TokenHash: token.TokenHash, CreatedAt: token.CreatedAt, ExpiresAt: token.ExpiresAt,
					})
					return err
				},
			})
		})
	}
}
