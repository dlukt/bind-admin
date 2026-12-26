package appconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// DatabaseConfig selects the database shared by accounts and application data.
// An empty backend selects SQLite.
type DatabaseConfig struct {
	Backend     string
	StateDir    string
	PostgresDSN string
}

func DatabaseFromEnv(getenv func(string) string) DatabaseConfig {
	return DatabaseConfig{
		Backend:     strings.TrimSpace(getenv("BIND_ADMIN_AUTH_BACKEND")),
		StateDir:    getenv("BIND_ADMIN_STATE_DIR"),
		PostgresDSN: getenv("BIND_ADMIN_POSTGRES_DSN"),
	}
}

// SQLiteDatabase prepares the private database file and returns its connection URL.
func SQLiteDatabase(stateDir string) (url.URL, error) {
	dir, err := StateDir(stateDir)
	if err != nil {
		return url.URL{}, fmt.Errorf("resolve SQLite database path: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return url.URL{}, fmt.Errorf("create SQLite database directory: %w", err)
	}
	path := filepath.Join(dir, "accounts.sqlite3")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		if err := file.Close(); err != nil {
			return url.URL{}, fmt.Errorf("close new SQLite database file: %w", err)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return url.URL{}, fmt.Errorf("create SQLite database file: %w", err)
	}

	query := url.Values{"_pragma": {"foreign_keys(1)", "busy_timeout(5000)"}}
	return url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: query.Encode()}, nil
}
