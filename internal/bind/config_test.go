package bind

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDebianConfig(t *testing.T) {
	cfg, err := ConfigFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		MainConfig:      "/etc/bind/named.conf",
		WorkDir:         "/var/cache/bind",
		ManagedZonesDir: "/var/lib/bind/bind-admin",
		StateDir:        "/var/lib/bind-admin",
		ReadRoots:       []string{"/etc/bind", "/var/cache/bind", "/var/lib/bind", "/usr/share/dns"},
		WriteRoots:      []string{"/var/lib/bind/bind-admin"},
		Unit:            "named.service",
		Tools: Tools{
			Named:     "/usr/sbin/named",
			CheckConf: "/usr/bin/named-checkconf",
			CheckZone: "/usr/bin/named-checkzone",
			RNDC:      "/usr/sbin/rndc",
		},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("Debian config = %#v, want %#v", cfg, want)
	}
}

func TestConfigOverrides(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"BIND_NAMED_CONF":        "/instances/test/config.conf",
		"BIND_WORK_DIR":          "/instances/test",
		"BIND_MANAGED_ZONES_DIR": "/instances/test/managed",
		"BIND_ADMIN_STATE_DIR":   ".test-state",
		"BIND_READ_ROOTS":        "/instances/test:/shared/zones",
		"BIND_WRITE_ROOTS":       "/instances/test/managed",
		"BIND_UNIT":              "named@test.service",
		"BIND_NAMED":             "/custom/bin/named",
		"BIND_NAMED_CHECKCONF":   "/custom/bin/named-checkconf",
		"BIND_NAMED_CHECKZONE":   "/custom/bin/named-checkzone",
		"BIND_RNDC":              "/custom/bin/rndc",
		"BIND_RNDC_CONF":         "/control/rndc config",
		"BIND_RNDC_KEY":          "/control/rndc key",
		"BIND_RNDC_SERVER":       "::1",
		"BIND_RNDC_PORT":         "19530",
	}
	cfg, err := ConfigFromEnv(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		MainConfig:      env["BIND_NAMED_CONF"],
		WorkDir:         env["BIND_WORK_DIR"],
		ManagedZonesDir: env["BIND_MANAGED_ZONES_DIR"],
		StateDir:        filepath.Join(cwd, ".test-state"),
		ReadRoots:       []string{"/instances/test", "/shared/zones"},
		WriteRoots:      []string{"/instances/test/managed"},
		Unit:            env["BIND_UNIT"],
		Tools: Tools{
			Named:     env["BIND_NAMED"],
			CheckConf: env["BIND_NAMED_CHECKCONF"],
			CheckZone: env["BIND_NAMED_CHECKZONE"],
			RNDC:      env["BIND_RNDC"],
		},
		RNDC: RNDCConfig{
			ConfigFile: env["BIND_RNDC_CONF"],
			KeyFile:    env["BIND_RNDC_KEY"],
			Server:     "::1",
			Port:       19530,
		},
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("resolved config = %#v, want %#v", cfg, want)
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"BIND_NAMED_CHECKCONF", "named-checkconf"},
		{"BIND_WRITE_ROOTS", "/tmp/file::/tmp/other"},
		{"BIND_READ_ROOTS", "/tmp/bind:relative"},
		{"BIND_RNDC_CONF", "/tmp/rndc.conf\n"},
		{"BIND_RNDC_SERVER", "localhost -p 123"},
		{"BIND_RNDC_SERVER", "-fake.example"},
		{"BIND_RNDC_PORT", "0"},
		{"BIND_RNDC_PORT", "65536"},
		{"BIND_UNIT", "--user.service"},
		{"BIND_UNIT", "named.timer"},
	} {
		t.Run(tc.name+" "+tc.value, func(t *testing.T) {
			_, err := ConfigFromEnv(func(name string) string {
				if name == tc.name {
					return tc.value
				}
				return ""
			})
			if err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("configuration error = %v, want %s error", err, tc.name)
			}
		})
	}
}
