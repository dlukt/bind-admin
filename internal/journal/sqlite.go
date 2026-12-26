package journal

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/dlukt/bind-admin/internal/appconfig"
	queries "github.com/dlukt/bind-admin/internal/journal/db/sqlite"
	"github.com/pressly/goose/v3"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

func openSQLite(ctx context.Context, stateDir string) (*Store, error) {
	dsn, err := appconfig.SQLiteDatabase(stateDir)
	if err != nil {
		return nil, err
	}
	guard, err := lockSQLiteMigrations(ctx, dsn.Path+".app-migrations.lock")
	if err != nil {
		return nil, fmt.Errorf("lock SQLite journal migrations: %w", err)
	}
	defer guard.Close()

	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open SQLite journal: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := migrate(ctx, db, goose.DialectSQLite3); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply SQLite journal migrations: %w", err)
	}
	q := queries.New(db)
	return &Store{
		appendEvent: func(ctx context.Context, event Event) error {
			return q.InsertJournalEvent(ctx, queries.InsertJournalEventParams{
				ActorID:      string(event.Actor),
				OccurredAtUs: event.Time.UnixMicro(),
				TargetKind:   string(event.Target.Kind),
				TargetID:     event.Target.ID,
				Action:       string(event.Action),
				Result:       string(event.Result),
			})
		},
		listEvents: func(ctx context.Context, query searchQuery) ([]storedEvent, error) {
			var allTargets int64
			if query.allTargets {
				allTargets = 1
			}
			rows, err := q.ListJournalEvents(ctx, queries.ListJournalEventsParams{
				FromUs: query.from, ThroughUs: query.through,
				BeforeUs: query.before.time, BeforeID: query.before.id,
				FilterAction: string(query.action), FilterResult: string(query.result),
				AllTargets: allTargets, ReadableTargets: string(query.targets), BatchSize: journalBatchSize,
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
		closeDB: db.Close,
	}, nil
}

// The sidecar lock serializes version reads and migrations across processes.
// Closing it releases the lock, including when a process exits unexpectedly.
func lockSQLiteMigrations(ctx context.Context, path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			_ = file.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
