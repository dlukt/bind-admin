package bind

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func findSettingScope(t *testing.T, settings *ConfigSettings, kind, name, view string) int {
	t.Helper()
	for index, scope := range settings.Scopes {
		if scope.Kind == kind && scope.Name == name && scope.View == view {
			return index
		}
	}
	t.Fatalf("no settings for %s %s in %s", kind, name, view)
	return -1
}

func TestServiceSettingRoundTrip(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\nlinked to json-c version: 0.18\n")
	logPath := filepath.Join(cfg.WorkDir, "logs.conf")
	logText := "logging {\r\n" +
		"  channel query_log {\r\n    file \"queries.log\" versions 3 size 4m;\r\n" +
		"    future-option { preserve me; };\r\n    severity /* unchanged comment */ info;\r\n" +
		"    print-time iso8601;\r\n  };\r\n  category queries { query_log; };\r\n};\r\n"
	writeFile(t, logPath, logText)
	main := `include "logs.conf";
options { allow-transfer port 853 transport TLS { none; }; allow-update { none; }; };
view "inside" {
  allow-transfer { localhost; };
  zone "example.test" { type primary; file "db"; future-zone-clause 7; };
};
statistics-channels { inet 127.0.0.1 port 18080 allow { localhost; }; };
tls "inside-profile" {
  key-file "private-tls-key";
  dhparam-file "private-tls-parameters";
  protocols { TLSv1.2; };
  future-tls-clause retained;
};
`
	writeFile(t, cfg.MainConfig, main)
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	scope := findSettingScope(t, settings, ConfigLoggingScope, "", "")
	index := findSetting(t, settings, scope, "channel", true)
	row, _ := settings.Setting(scope, index)
	if !row.Editable || row.Label != "query_log" || row.Value.Log.Rotation != "versions 3 size 4m" {
		t.Fatal("configured log channel did not preserve its name and rotation fields")
	}
	update := row.Value
	update.Log.Severity = "debug 2"
	draft := prepareSettingDraft(t, settings, scope, index, update)
	assertSettingEdit(t, draft, logPath, strings.Replace(logText, "comment */ info;", "comment */ debug 2;", 1))
	if strings.Contains(draft.Preview().Files[0].Text, "unchanged comment") {
		t.Fatal("preview exposed a protected configuration comment")
	}

	scope = findSettingScope(t, settings, ConfigZoneScope, "example.test", "inside")
	index = findSetting(t, settings, scope, "allow-transfer", false)
	row, _ = settings.Setting(scope, index)
	if row.Inherited.File != cfg.MainConfig || row.Inherited.Line != 4 {
		t.Fatalf("zone transfer inheritance = %+v", row.Inherited)
	}
	draft = prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Port: "853", Transport: "tls", Entries: "localhost;"})
	assertSettingEdit(t, draft, cfg.MainConfig, strings.Replace(main, "future-zone-clause 7; };", "future-zone-clause 7; \n\tallow-transfer port 853 transport tls { localhost; };\n};", 1))

	scope = findSettingScope(t, settings, ConfigTLSScope, "inside-profile", "")
	index = findSetting(t, settings, scope, "protocols", true)
	draft = prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Entries: "TLSv1.3;"})
	assertSettingEdit(t, draft, cfg.MainConfig, strings.Replace(main, "protocols { TLSv1.2;", "protocols { TLSv1.3;", 1))
	if diff := draft.Preview().Files[0].Text; strings.Contains(diff, "private-tls") {
		t.Fatal("TLS preview exposed a protected file path")
	}
}

func TestServiceSettingsRejectUnapprovedFiles(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\n")
	profile := filepath.Join(cfg.WorkDir, "tls.conf")
	key := filepath.Join(cfg.WorkDir, "tsig.conf")
	target := filepath.Join(t.TempDir(), "outside.conf")
	writeFile(t, target, `key "test-key" { algorithm hmac-sha256; secret "Zml4dHVyZQ=="; };`+"\n")
	writeFile(t, key, `key "test-key" { algorithm hmac-sha256; secret "Zml4dHVyZQ=="; }; options { recursion no; };`+"\n")
	writeFile(t, profile, `tls "test-profile" { key-file "redirected.conf"; cert-file "tls.conf"; };`+"\n")
	if err := os.Symlink(target, filepath.Join(cfg.WorkDir, "redirected.conf")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, cfg.MainConfig, "")
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if settings.Statistics {
		t.Fatal("statistics cannot be enabled in the fixture without a statistics library")
	}
	for _, tc := range []struct {
		scope, name string
		input       ConfigSettingInput
	}{
		{ConfigTSIGScope, "key", ConfigSettingInput{Value: target}},
		{ConfigTSIGScope, "key", ConfigSettingInput{Value: filepath.Join(cfg.WorkDir, "redirected.conf")}},
		{ConfigTSIGScope, "key", ConfigSettingInput{Value: key}},
		{ConfigNewTLSScope, "tls", ConfigSettingInput{Value: profile}},
		{ConfigLoggingScope, "channel", ConfigSettingInput{Name: "outside", Log: ConfigLogInput{Destination: "file", File: target}}},
	} {
		scope := findSettingScope(t, settings, tc.scope, "", "")
		index := findSetting(t, settings, scope, tc.name, false)
		source, err := settings.ReadSource(scope, index)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := settings.ProposeDraft(t.Context(), source, scope, index, tc.input); !errors.Is(err, ErrConfigSettingReference) {
			t.Fatalf("%s accepted an unapproved file or returned the wrong error: %v", tc.name, err)
		}
	}
	writeFile(t, key, `key "test-key" { algorithm hmac-sha256; secret "Zml4dHVyZQ=="; };`+"\n")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	scope := findSettingScope(t, settings, ConfigTSIGScope, "", "")
	index := findSetting(t, settings, scope, "key", false)
	source, err := settings.ReadSource(scope, index)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := settings.ProposeDraft(t.Context(), source, scope, index, ConfigSettingInput{Value: key}); !errors.Is(err, ErrConfigSettingReference) {
		t.Fatal("the TSIG attachment accepted a world-readable key")
	}
	assertFileText(t, cfg.MainConfig, "")
}

func TestZonePolicyScopesKeepDeclaredClass(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\n")
	b := openInstance(t, cfg)
	for _, test := range []struct {
		name, text string
		want       []string
	}{
		{
			name: "explicit class in an invalid implicit-view configuration",
			text: `zone "example.test" { type primary; file "ordinary.db"; };
zone "example.test" CHAOS { type primary; file "chaos.db"; };
`,
			want: []string{"IN", "CH"},
		},
		{
			name: "enclosing class in a non-IN view",
			text: `view "chaos" CHAOS {
  zone "example.test" { type primary; file "chaos.db"; };
};`,
			want: []string{"CH"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			writeFile(t, cfg.MainConfig, test.text)
			settings, err := b.ConfigSettings(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var classes []string
			for _, scope := range settings.Scopes {
				if scope.Kind == ConfigZoneScope {
					classes = append(classes, scope.Class)
				}
			}
			if !slices.Equal(test.want, classes) {
				t.Fatalf("zone policy scope classes = %v, want %v", classes, test.want)
			}
		})
	}
}
