package bind

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func settingsTestConfig(t *testing.T, version string) Config {
	t.Helper()
	cfg := testConfig(t)
	cfg.WriteRoots = append(cfg.WriteRoots, cfg.WorkDir)
	cfg.Tools.Named = script(t, cfg.WorkDir, "named", "printf '%s' '"+version+"'\n")
	return cfg
}

func findSetting(t *testing.T, settings *ConfigSettings, scope int, name string, configured bool) int {
	t.Helper()
	for index, row := range settings.Scopes[scope].Settings {
		if row.Name == name && row.Configured == configured {
			return index
		}
	}
	t.Fatalf("no %s form in %+v", name, settings.Scopes[scope])
	return -1
}

func prepareSettingDraft(t *testing.T, settings *ConfigSettings, scope, index int, input ConfigSettingInput) *Draft {
	t.Helper()
	source, err := settings.ReadSource(scope, index)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := settings.ProposeDraft(t.Context(), source, scope, index, input)
	if err != nil {
		t.Fatal(err)
	}
	return draft
}

func assertSettingEdit(t *testing.T, draft *Draft, path, want string) {
	t.Helper()
	if len(draft.files) != 1 || draft.files[0].Base.Path != path || draft.files[0].After != want {
		t.Fatalf("configuration setting changed unexpected bytes: %+v\nwant %q", draft.files, want)
	}
	if preview := draft.Preview(); !preview.Reconfigure || preview.ConfigPath != path || len(preview.Files) != 1 {
		t.Fatalf("setting preview = %+v", preview)
	}
}

func TestConfigSettingsRoundTrip(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\nlinked to libnghttp2 version: 1.71.0\n")
	optionsPath := filepath.Join(cfg.WorkDir, "options.conf")
	viewPath := filepath.Join(cfg.WorkDir, "view.conf")
	aclPath := filepath.Join(cfg.WorkDir, "acl.conf")
	main := "include \"acl.conf\";\r\ninclude \"options.conf\";\nview \"inside\" {\n  include \"view.conf\";\n  future-view-statement allowed;\n};\n"
	options := "options {\r\n  recursion /* resolver comment */ no;\r\n" +
		"  future-global-statement { preserve me; };\n" +
		"  listen-on port 5300 /* listener comment */ tls ephemeral { 127.0.0.1; /* within ACL */ 192.0.2.1; };\r\n" +
		"  session-keyfile \"private-setting-path\";\n  forward first;\r\n};\n"
	view := "match-clients { site; };\nrecursion true;\n"
	acl := "acl \"site\" { 127.0.0.0/8; /* keep ACL note */ !{ 192.0.2.9; }; };\n"
	writeFile(t, cfg.MainConfig, main)
	writeFile(t, optionsPath, options)
	writeFile(t, viewPath, view)
	writeFile(t, aclPath, acl)
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if settings.Version != "9.20.32" || !settings.HTTP || len(settings.Scopes) != 10 ||
		settings.Scopes[0].Source.File != optionsPath || settings.Scopes[1].Name != "site" ||
		settings.Scopes[2].Class != "IN" || settings.Scopes[2].Name != "inside" {
		t.Fatalf("unexpected settings scopes: %+v", settings.Scopes)
	}
	globalIndex := findSetting(t, settings, 0, "recursion", true)
	global, _ := settings.Setting(0, globalIndex)
	if global.Source.File != optionsPath || global.Source.Line != 2 || global.Source.Column != 3 || global.Value.Value != "no" {
		t.Fatalf("global recursion = %+v", global)
	}
	assertSettingEdit(t, prepareSettingDraft(t, settings, 0, globalIndex, ConfigSettingInput{Remove: true}),
		optionsPath, strings.Replace(options, "recursion /* resolver comment */ no;", " /* resolver comment */ ", 1))
	globalDraft := prepareSettingDraft(t, settings, 0, globalIndex, ConfigSettingInput{Value: "yes"})
	assertSettingEdit(t, globalDraft, optionsPath, strings.Replace(options, "resolver comment */ no", "resolver comment */ yes", 1))
	if diff := globalDraft.Preview().Files[0].Text; strings.Contains(diff, "private-setting-path") || strings.Contains(diff, "resolver comment") {
		t.Fatalf("setting preview disclosed protected text: %q", diff)
	}

	viewIndex := findSetting(t, settings, 2, "recursion", true)
	if noChange := prepareSettingDraft(t, settings, 2, viewIndex, ConfigSettingInput{Value: "yes"}); len(noChange.Preview().Files) != 0 {
		t.Fatal("an unchanged boolean altered its original spelling")
	}
	assertSettingEdit(t, prepareSettingDraft(t, settings, 2, viewIndex, ConfigSettingInput{Value: "no"}),
		viewPath, strings.Replace(view, "recursion true;", "recursion no;", 1))
	forwardIndex := findSetting(t, settings, 2, "forward", false)
	inherited, _ := settings.Setting(2, forwardIndex)
	if inherited.Inherited.File != optionsPath || inherited.Source.File != cfg.MainConfig {
		t.Fatalf("scope of inherited forward mode is incorrect: %+v", inherited)
	}
	assertSettingEdit(t, prepareSettingDraft(t, settings, 2, forwardIndex, ConfigSettingInput{Value: "only"}),
		cfg.MainConfig, strings.Replace(main, "\n};", "\n\tforward only;\r\n};", 1))

	listenerIndex := findSetting(t, settings, 0, "listen-on", true)
	listener, _ := settings.Setting(0, listenerIndex)
	listenerDraft := prepareSettingDraft(t, settings, 0, listenerIndex, ConfigSettingInput{
		Port: "5301", TLS: listener.Value.TLS, Entries: "127.0.0.1;\r\n192.0.2.8;",
	})
	wantListener := strings.NewReplacer("port 5300", "port 5301", "192.0.2.1", "192.0.2.8").Replace(options)
	assertSettingEdit(t, listenerDraft, optionsPath, wantListener)

	aclRow, _ := settings.Setting(1, 0)
	if strings.Contains(aclRow.Value.Entries, "keep ACL note") || !strings.Contains(aclRow.Value.Entries, "127.0.0.0/8;") {
		t.Fatalf("ACL was not safely projected: %+v", aclRow)
	}
	assertSettingEdit(t, prepareSettingDraft(t, settings, 1, 0, ConfigSettingInput{Entries: "127.0.0.0/8; !{ 192.0.2.8; };"}),
		aclPath, strings.Replace(acl, "192.0.2.9", "192.0.2.8", 1))
	newACL := len(settings.Scopes) - 2
	assertSettingEdit(t, prepareSettingDraft(t, settings, newACL, 0, ConfigSettingInput{Name: "new-acl", Entries: "none;"}),
		cfg.MainConfig, main+"acl \"new-acl\" { none; };\r\n")
	newView := len(settings.Scopes) - 1
	assertSettingEdit(t, prepareSettingDraft(t, settings, newView, 0, ConfigSettingInput{Name: "guest", Class: "IN", Entries: "127.0.0.1;"}),
		cfg.MainConfig, main+"view \"guest\" IN { match-clients { 127.0.0.1; }; };\r\n")
	assertFileText(t, optionsPath, options)
	assertFileText(t, cfg.MainConfig, main)
}

func TestConfigSettingsSharedAndProtectedSources(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\n")
	fragment := filepath.Join(cfg.WorkDir, "shared.conf")
	addressList := filepath.Join(cfg.WorkDir, "addresses.conf")
	writeFile(t, cfg.MainConfig, `options { allow-query { include "addresses.conf"; }; };
view "private" { include "shared.conf"; };
view "public" { include "shared.conf"; };
`)
	writeFile(t, fragment, "recursion no;\n")
	writeFile(t, addressList, "192.0.2.1;\n")
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scope int
		name  string
	}{{0, "allow-query"}, {1, "recursion"}, {2, "recursion"}} {
		index := findSetting(t, settings, tc.scope, tc.name, true)
		row, _ := settings.Setting(tc.scope, index)
		if row.Editable || !row.SourceEditor || row.Value != (ConfigSettingInput{}) {
			t.Fatalf("shared or include-spanning setting exposed an editable value: %+v", row)
		}
		if _, err := settings.ReadSource(tc.scope, index); !errors.Is(err, ErrConfigSettingTarget) {
			t.Fatalf("read a structured source with ambiguous scope: %v", err)
		}
	}
	cfg.WriteRoots = []string{cfg.ManagedZonesDir}
	readOnly, err := openInstance(t, cfg).ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	row, _ := readOnly.Setting(0, findSetting(t, readOnly, 0, "recursion", false))
	if row.Editable || row.SourceEditor {
		t.Fatalf("form ignored the configured write roots: %+v", row)
	}
}

func TestConfigSettingsFeatureGatesAndValues(t *testing.T) {
	for _, tc := range []struct {
		name, version   string
		supported, http bool
	}{
		{"old branch", "BIND 9.18.39\n", false, false},
		{"without HTTP support", "BIND 9.20.32\n", true, false},
		{"with HTTP support", "BIND 9.20.32\nlinked to libnghttp2 version: 1.71.0\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := settingsTestConfig(t, tc.version)
			writeFile(t, cfg.MainConfig, "// no options yet")
			settings, err := openInstance(t, cfg).ConfigSettings(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if settings.Supported != tc.supported || settings.HTTP != tc.http {
				t.Fatalf("unexpected capabilities for %s: %+v", tc.version, settings)
			}
			for _, row := range settings.Scopes[0].Settings {
				if row.Editable != tc.supported {
					t.Fatalf("incorrect edit availability for %s", row.Name)
				}
				if row.Name == "https-port" && !tc.http {
					t.Fatal("HTTPS port was offered by a build without HTTP support")
				}
			}
			if !tc.supported {
				return
			}
			index := findSetting(t, settings, 0, "listen-on", false)
			source, err := settings.ReadSource(0, index)
			if err != nil {
				t.Fatal(err)
			}
			input := ConfigSettingInput{Port: "8853", TLS: "ephemeral", Entries: "127.0.0.1;"}
			draft := prepareSettingDraft(t, settings, 0, index, input)
			assertSettingEdit(t, draft, cfg.MainConfig, "// no options yet\noptions {\n\tlisten-on port 8853 tls \"ephemeral\" { 127.0.0.1; };\n};\n")
			bad := []ConfigSettingInput{
				{Port: "65536", Entries: "none;"},
				{Entries: "none; }; recursion yes;"},
				{Entries: `include "elsewhere.conf";`},
				{TLS: `profile\`, Entries: "none;"},
			}
			if !tc.http {
				bad = append(bad, ConfigSettingInput{TLS: "ephemeral", HTTP: "default", Entries: "none;"})
			}
			for _, value := range bad {
				if _, err := settings.ProposeDraft(t.Context(), source, 0, index, value); !errors.Is(err, ErrConfigSettingValue) {
					t.Errorf("unexpected result for invalid setting %+v: %v", value, err)
				}
			}
		})
	}
}
