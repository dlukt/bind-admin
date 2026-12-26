package journal

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/dlukt/bind-admin/internal/appconfig"
)

// Store reads and appends structured events in the application's database.
type Store struct {
	appendEvent func(context.Context, Event) error
	listEvents  func(context.Context, searchQuery) ([]storedEvent, error)
	closeDB     func() error
}

// Open applies the app migrations and opens the persistent journal.
func Open(ctx context.Context, cfg appconfig.DatabaseConfig) (*Store, error) {
	switch cfg.Backend {
	case "", "sqlite":
		return openSQLite(ctx, cfg.StateDir)
	case "postgres":
		return openPostgres(ctx, cfg.PostgresDSN)
	default:
		return nil, errors.New("BIND_ADMIN_AUTH_BACKEND must be sqlite or postgres")
	}
}

func (s *Store) Close() error {
	return s.closeDB()
}

// Recorder logs and persists each event. The write has its own deadline so
// disconnecting the client cannot cancel the audit of a completed action.
func (s *Store) Recorder(logger *slog.Logger) Record {
	logEvent := NewRecorder(logger)
	return func(ctx context.Context, event Event) {
		logEvent(ctx, event)
		writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.appendEvent(writeCtx, event); err != nil {
			// A driver error can contain connection settings or SQL values.
			logger.ErrorContext(ctx, "persist application event")
		}
	}
}
