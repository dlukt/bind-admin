//go:build e2e

package e2e

import (
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/appconfig"
	"github.com/dlukt/bind-admin/internal/journal"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

func TestJournalOnEmptyDatabase(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) {
		testJournalOnEmptyDatabase(t, appconfig.DatabaseConfig{StateDir: filepath.Join(t.TempDir(), "state ?#")})
	})
	t.Run("PostgreSQL", func(t *testing.T) {
		testJournalOnEmptyDatabase(t, appconfig.DatabaseConfig{Backend: "postgres", PostgresDSN: postgresTestDSN(t)})
	})
}

func testJournalOnEmptyDatabase(t *testing.T, database appconfig.DatabaseConfig) {
	t.Helper()
	history, err := journal.Open(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	occurredAt := time.Date(2026, 12, 26, 10, 0, 0, 123456000, time.UTC)
	want := []journal.Event{
		{Actor: "admin-id", Time: occurredAt, Target: access.Object{Kind: access.Zones, ID: "external/IN/example.org."}, Action: journal.ViewPage, Result: journal.Forbidden},
		{Time: occurredAt.Add(time.Microsecond), Target: access.Object{Kind: access.Session}, Action: journal.SignIn, Result: journal.InvalidLogin},
	}
	record := history.Recorder(slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, event := range want {
		record(ctx, event)
	}
	if err := history.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := journal.Open(t.Context(), database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	db := openJournalTestDB(t, database)
	assertJournalVersion(t, db)
	if _, err := db.ExecContext(t.Context(), "SELECT 1 FROM users"); err == nil {
		t.Fatal("app migrations unexpectedly initialized the account schema")
	}
	if got := readJournalEvents(t, db); !slices.Equal(got, want) {
		t.Fatalf("reopened journal has events %+v, want %+v", got, want)
	}
}

func openJournalTestDB(t *testing.T, database appconfig.DatabaseConfig) *sql.DB {
	t.Helper()
	driver, dsn := "pgx", database.PostgresDSN
	if database.Backend != "postgres" {
		sqliteURL, err := appconfig.SQLiteDatabase(database.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		driver, dsn = "sqlite", sqliteURL.String()
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal("could not connect to the journal test database")
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func assertJournalVersion(t *testing.T, db *sql.DB) {
	t.Helper()
	const query = "SELECT COUNT(*), COALESCE(MAX(version_id), 0) FROM bind_admin_schema_version WHERE is_applied AND version_id > 0"
	var count, version int
	if err := db.QueryRowContext(t.Context(), query).Scan(&count, &version); err != nil {
		t.Fatal(err)
	}
	if count != 1 || version != 1 {
		t.Fatalf("app migration count = %d, version = %d, want 1 applied version at 1", count, version)
	}
}

func readJournalEvents(t *testing.T, db *sql.DB) []journal.Event {
	t.Helper()
	const query = "SELECT actor_id, occurred_at_us, target_kind, target_id, action, result FROM journal_events ORDER BY id"
	rows, err := db.QueryContext(t.Context(), query)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []journal.Event
	for rows.Next() {
		var event journal.Event
		var occurredAt int64
		if err := rows.Scan(&event.Actor, &occurredAt, &event.Target.Kind, &event.Target.ID, &event.Action, &event.Result); err != nil {
			t.Fatal(err)
		}
		event.Time = time.UnixMicro(occurredAt).UTC()
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func requireJournalEvents(t *testing.T, db *sql.DB, want []journal.Event) {
	t.Helper()
	events := readJournalEvents(t, db)
	for _, expected := range want {
		found := slices.ContainsFunc(events, func(event journal.Event) bool {
			return event.Actor == expected.Actor && !event.Time.IsZero() && event.Target == expected.Target &&
				event.Action == expected.Action && event.Result == expected.Result
		})
		if !found {
			t.Errorf("missing persisted %s event with result %s and target %+v", expected.Action, expected.Result, expected.Target)
		}
	}
}
