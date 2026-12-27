// Package bind provides bounded access to a local BIND installation.
package bind

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/dlukt/bind-admin/internal/appconfig"
)

type Config struct {
	MainConfig      string
	WorkDir         string // The working directory before named parses options.
	ManagedZonesDir string
	StateDir        string
	ReadRoots       []string
	WriteRoots      []string
	Unit            string
	StatusLog       string
	Tools           Tools
	RNDC            RNDCConfig
	DNSTargets      []DNSViewTarget
	DNSUpdateKeys   []DNSUpdateKey
}

type Tools struct {
	Named     string
	CheckConf string
	CheckZone string
	RNDC      string
}

// RNDCConfig selects the control connection. Empty fields defer to the
// installed rndc defaults. ConfigFile and KeyFile are operator-managed files.
type RNDCConfig struct {
	ConfigFile string
	KeyFile    string
	Server     string
	Port       uint16
}

func DebianConfig() Config {
	const zones = "/var/lib/bind/bind-admin"
	return Config{
		MainConfig:      "/etc/bind/named.conf",
		WorkDir:         "/var/cache/bind",
		ManagedZonesDir: zones,
		StateDir:        appconfig.DefaultStateDir,
		ReadRoots:       []string{"/etc/bind", "/var/cache/bind", "/var/lib/bind", "/usr/share/dns"},
		WriteRoots:      []string{zones},
		Unit:            "named.service",
		Tools: Tools{
			Named:     "/usr/sbin/named",
			CheckConf: "/usr/bin/named-checkconf",
			CheckZone: "/usr/bin/named-checkzone",
			RNDC:      "/usr/sbin/rndc",
		},
	}
}

// ConfigFromEnv reads BIND settings from the service environment.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := DebianConfig()
	for _, option := range cfg.pathOptions() {
		if value := getenv(option.name); value != "" {
			*option.path = value
		}
	}
	for name, roots := range map[string]*[]string{
		"BIND_READ_ROOTS":  &cfg.ReadRoots,
		"BIND_WRITE_ROOTS": &cfg.WriteRoots,
	} {
		if value := getenv(name); value != "" {
			*roots = filepath.SplitList(value)
		}
	}
	if unit := getenv("BIND_UNIT"); unit != "" {
		cfg.Unit = unit
	}
	cfg.RNDC.Server = getenv("BIND_RNDC_SERVER")
	if value := getenv("BIND_RNDC_PORT"); value != "" {
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return Config{}, fmt.Errorf("BIND_RNDC_PORT must be an integer from 1 to 65535")
		}
		cfg.RNDC.Port = uint16(port)
	}
	if value := getenv("BIND_DNS_TARGETS"); value != "" {
		if err := json.Unmarshal([]byte(value), &cfg.DNSTargets); err != nil {
			return Config{}, errDNSViewTargets
		}
	}
	if value := getenv("BIND_DNS_UPDATE_KEYS"); value != "" {
		if err := json.Unmarshal([]byte(value), &cfg.DNSUpdateKeys); err != nil {
			return Config{}, errDNSUpdateKeys
		}
	}
	return cfg.resolved()
}

type pathOption struct {
	name string
	path *string
}

func (cfg *Config) pathOptions() []pathOption {
	return []pathOption{
		{"BIND_NAMED_CONF", &cfg.MainConfig},
		{"BIND_WORK_DIR", &cfg.WorkDir},
		{"BIND_MANAGED_ZONES_DIR", &cfg.ManagedZonesDir},
		{"BIND_ADMIN_STATE_DIR", &cfg.StateDir},
		{"BIND_NAMED", &cfg.Tools.Named},
		{"BIND_NAMED_CHECKCONF", &cfg.Tools.CheckConf},
		{"BIND_NAMED_CHECKZONE", &cfg.Tools.CheckZone},
		{"BIND_RNDC", &cfg.Tools.RNDC},
		{"BIND_RNDC_CONF", &cfg.RNDC.ConfigFile},
		{"BIND_RNDC_KEY", &cfg.RNDC.KeyFile},
		{"BIND_STATUS_LOG", &cfg.StatusLog},
	}
}

func (cfg Config) resolved() (Config, error) {
	stateDir, err := appconfig.StateDir(cfg.StateDir)
	if err != nil {
		return Config{}, fmt.Errorf("resolve BIND_ADMIN_STATE_DIR: %w", err)
	}
	cfg.StateDir = stateDir
	cfg.ReadRoots = slices.Clone(cfg.ReadRoots)
	cfg.WriteRoots = slices.Clone(cfg.WriteRoots)
	for _, option := range cfg.pathOptions() {
		if *option.path == "" && (option.name == "BIND_RNDC_CONF" || option.name == "BIND_RNDC_KEY" || option.name == "BIND_STATUS_LOG") {
			continue
		}
		if err := cleanAbsolutePath(option.name, option.path); err != nil {
			return Config{}, err
		}
	}
	for _, entry := range []struct {
		name  string
		roots []string
	}{
		{"BIND_READ_ROOTS", cfg.ReadRoots},
		{"BIND_WRITE_ROOTS", cfg.WriteRoots},
	} {
		for i := range entry.roots {
			if err := cleanAbsolutePath(entry.name, &entry.roots[i]); err != nil {
				return Config{}, err
			}
		}
	}
	if !appconfig.ValidServiceUnit(cfg.Unit) {
		return Config{}, fmt.Errorf("BIND_UNIT must name a systemd service unit")
	}
	if cfg.RNDC.Server != "" && !validServer(cfg.RNDC.Server) {
		return Config{}, fmt.Errorf("BIND_RNDC_SERVER must be a hostname or IP address")
	}
	cfg.DNSTargets = slices.Clone(cfg.DNSTargets)
	if err := validateDNSTargets(cfg.DNSTargets); err != nil {
		return Config{}, err
	}
	cfg.DNSUpdateKeys = slices.Clone(cfg.DNSUpdateKeys)
	if err := validateDNSUpdateKeys(cfg.DNSUpdateKeys); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func cleanAbsolutePath(setting string, path *string) error {
	if !filepath.IsAbs(*path) || !validPath(*path) {
		return fmt.Errorf("%s requires absolute paths without control characters", setting)
	}
	*path = filepath.Clean(*path)
	return nil
}

func validPath(path string) bool {
	return path != "" && strings.IndexFunc(path, unicode.IsControl) == -1
}

var hostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validServer(server string) bool {
	if !validPath(server) {
		return false
	}
	if addr, err := netip.ParseAddr(server); err == nil {
		return addr.Zone() == "" || hostLabel.MatchString(addr.Zone())
	}
	host := strings.TrimSuffix(server, ".")
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}
