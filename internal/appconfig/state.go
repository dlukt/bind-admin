package appconfig

import "path/filepath"

const DefaultStateDir = "/var/lib/bind-admin"

// StateDir resolves the configured app state path relative to the service's
// working directory. An empty setting uses the Debian installation path.
func StateDir(path string) (string, error) {
	if path == "" {
		return DefaultStateDir, nil
	}
	return filepath.Abs(path)
}
