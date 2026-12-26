package journal

import (
	"context"
	"errors"
	"strings"

	queries "github.com/dlukt/bind-admin/internal/journal/db/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// The app schema has its own migration lock, separate from the auth schema.
const postgresMigrationLock int64 = 0x62696e646170706d

func openPostgres(ctx context.Context, dsn string) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("BIND_ADMIN_POSTGRES_DSN is required for the PostgreSQL journal")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid BIND_ADMIN_POSTGRES_DSN for the journal")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("open PostgreSQL pool for the journal")
	}
	if err := migratePostgres(ctx, pool); err != nil {
		pool.Close()
		// PostgreSQL errors may include credentials supplied in the DSN.
		return nil, errors.New("apply PostgreSQL journal migrations")
	}
	db := queries.New(pool)
	return &Store{
		appendEvent: func(ctx context.Context, event Event) error {
			return db.InsertJournalEvent(ctx, queries.InsertJournalEventParams{
				ActorID:      string(event.Actor),
				OccurredAtUs: event.Time.UnixMicro(),
				TargetKind:   string(event.Target.Kind),
				TargetID:     event.Target.ID,
				Action:       string(event.Action),
				Result:       string(event.Result),
			})
		},
		listEvents: func(ctx context.Context, query searchQuery) ([]storedEvent, error) {
			rows, err := db.ListJournalEvents(ctx, queries.ListJournalEventsParams{
				FromUs: query.from, ThroughUs: query.through,
				BeforeUs: query.before.time, BeforeID: query.before.id,
				FilterAction: string(query.action), FilterResult: string(query.result),
				AllTargets: query.allTargets, ReadableTargets: query.targets, BatchSize: journalBatchSize,
			})
			if err != nil {
				return nil, err
			}
			events := make([]storedEvent, 0, len(rows))
			for _, row := range rows {
				events = append(events, storedEvent(row))
			}
			return events, nil
		},
		closeDB: func() error {
			pool.Close()
			return nil
		},
	}, nil
}

func migratePostgres(ctx context.Context, pool *pgxpool.Pool) error {
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockID(postgresMigrationLock))
	if err != nil {
		return err
	}
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	return migrate(ctx, db, goose.DialectPostgres, goose.WithSessionLocker(locker))
}
