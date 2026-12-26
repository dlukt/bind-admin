package journal

import (
	"context"
	"database/sql"
	"embed"
	"io/fs"

	"github.com/pressly/goose/v3"
)

//go:embed migrations/*/*.sql
var migrations embed.FS

func migrate(ctx context.Context, db *sql.DB, dialect goose.Dialect, opts ...goose.ProviderOption) error {
	source, err := fs.Sub(migrations, "migrations/"+string(dialect))
	if err != nil {
		return err
	}
	opts = append(opts, goose.WithTableName("bind_admin_schema_version"), goose.WithDisableGlobalRegistry(true))
	provider, err := goose.NewProvider(dialect, db, source, opts...)
	if err != nil {
		return err
	}
	_, err = provider.Up(ctx)
	return err
}
