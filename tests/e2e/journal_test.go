//go:build e2e

package e2e

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/deicod/auth/core"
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
	t.Run("Search", func(t *testing.T) { testJournalSearch(t, reopened) })
}

func testJournalSearch(t *testing.T, history *journal.Store) {
	t.Helper()
	const actor = "66f98460-410a-4383-88ef-440b123679a5"
	const otherActor = "8038443f-58e9-4384-8aa2-2873f3165ec8"
	record := history.Recorder(slog.New(slog.DiscardHandler))
	sameTime := time.Date(2026, 12, 27, 8, 0, 0, 456789000, time.UTC)
	zone := func(index int) string { return fmt.Sprintf("internal/IN/task-%02d.example.", index) }
	for index := 1; index <= 52; index++ {
		record(t.Context(), journal.Event{Actor: actor, Time: sameTime,
			Target: access.Object{Kind: access.Zones, ID: zone(index)}, Action: journal.ViewPage, Result: journal.Failed})
	}
	for range 150 {
		record(t.Context(), journal.Event{Actor: otherActor, Time: sameTime,
			Target: access.Object{Kind: access.Zones, ID: "external/IN/private."}, Action: journal.ViewPage, Result: journal.Failed})
	}
	grants, err := access.ParseGrants(`{"reader":[{"kind":"zones","id":"internal/IN/task-05.example."}]}`)
	if err != nil {
		t.Fatal(err)
	}
	filter := journal.Filter{Actor: actor[:8], Action: journal.ViewPage, Result: journal.Failed, From: sameTime}
	admin := core.UserPublic{ID: actor, Role: core.RoleAdmin, IsVerified: true}
	first, err := history.Search(t.Context(), admin, grants, filter)
	if err != nil || len(first.Entries) != 50 || first.Next.String() == "" {
		t.Fatalf("expected a full page and an older page: %d rows, %v", len(first.Entries), err)
	}
	for index, entry := range first.Entries {
		if entry.Target.ID != zone(52-index) || !entry.Time.Equal(sameTime) {
			t.Errorf("unexpected entry at page position %d: %+v", index, entry)
		}
	}
	filter.Before, err = journal.ParseCursor(first.Next.String())
	if err != nil {
		t.Fatal(err)
	}
	second, err := history.Search(t.Context(), admin, grants, filter)
	if err != nil || len(second.Entries) != 2 || second.Next.String() != "" {
		t.Fatalf("expected a last page of two entries: %d rows, %v", len(second.Entries), err)
	}
	if second.Entries[0].Target.ID != zone(2) || second.Entries[1].Target.ID != zone(1) {
		t.Fatal("time ties did not preserve the page boundaries")
	}
	reader := core.UserPublic{ID: "reader", Role: core.RoleUser, IsVerified: true}
	filter.Before = journal.Cursor{}
	restricted, err := history.Search(t.Context(), reader, grants, filter)
	if err != nil || len(restricted.Entries) != 1 || restricted.Entries[0].Target.ID != zone(5) || restricted.Next.String() != "" {
		t.Fatalf("object access did not restrict the search to a single zone: %d rows, %v", len(restricted.Entries), err)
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
