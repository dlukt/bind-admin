package bind

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestResponsePolicySettingPreservesScopeAndBytes(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\n")
	path := filepath.Join(cfg.WorkDir, "inside.conf")
	main := `options { response-policy { zone "global.test"; }; };
view "inside" { include "inside.conf"; };
view "outside" {};
`
	inside := `response-policy {
    zone "inside.test" /* private comment */ policy disabled;
    zone "backup.test" log no max-policy-ttl 15m;
} qname-wait-recurse no;
session-keyfile "private-session-path";
`
	writeFile(t, cfg.MainConfig, main)
	writeFile(t, path, inside)
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	index := findSetting(t, settings, 1, responsePolicyDirective, true)
	row, _ := settings.Setting(1, index)
	if !row.Editable || row.Source.File != path || row.Source.Line != 1 ||
		row.Value.Value != "qname-wait-recurse no" || len(strings.Split(row.Value.Entries, "\n")) != 2 {
		t.Fatalf("RPZ form did not resolve the view setting: %+v", row)
	}
	if draft := prepareSettingDraft(t, settings, 1, index, row.Value); len(draft.Preview().Files) != 0 {
		t.Fatal("an unchanged ordered policy list altered its source")
	}
	update := row.Value
	update.Entries = strings.Replace(update.Entries, "policy disabled", "policy given", 1)
	draft := prepareSettingDraft(t, settings, 1, index, update)
	assertSettingEdit(t, draft, path, strings.Replace(inside, "policy disabled", "policy given", 1))
	preview := draft.Preview()
	want := []ZoneID{{"inside", "IN", "inside.test."}, {"inside", "IN", "backup.test."}}
	if !slices.Equal(preview.ResponsePolicyZones, want) || strings.Contains(preview.Files[0].Text, "private") {
		t.Fatalf("incorrect or unmasked policy preview: %+v", preview)
	}
	assertFileText(t, path, inside)
	assertFileText(t, cfg.MainConfig, main)

	source, err := settings.ReadSource(1, index)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []ConfigSettingInput{
		{Entries: "zone inside.test; }; include \"other.conf\";"},
		{Entries: "include \"other.conf\";"},
		{Entries: row.Value.Entries, Value: "recursive-only no; directory \"/\""},
		{Entries: row.Value.Entries, Value: "dnsrps-options { private-provider; }"},
	} {
		if _, err := settings.ProposeDraft(t.Context(), source, 1, index, input); !errors.Is(err, ErrConfigSettingValue) {
			t.Fatalf("invalid policy input crossed the setting boundary: %v", err)
		}
	}

	inherited, _ := settings.Setting(2, findSetting(t, settings, 2, responsePolicyDirective, false))
	if inherited.Inherited.File != cfg.MainConfig || inherited.Inherited.Line != 1 {
		t.Fatalf("missing source of inherited policy: %+v", inherited)
	}
}

func TestResponsePolicyProviderOptionsAreProtected(t *testing.T) {
	cfg := settingsTestConfig(t, "BIND 9.20.32 (Stable Release)\n")
	const original = `options {
  recursion yes;
  response-policy { zone "policy.test"; } dnsrps-options { private-provider-credentials; };
};
`
	writeFile(t, cfg.MainConfig, original)
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := settings.Setting(0, findSetting(t, settings, 0, responsePolicyDirective, true))
	if policy.Editable || policy.Value != (ConfigSettingInput{}) {
		t.Fatalf("provider settings should use the protected source editor: %+v", policy)
	}
	source, err := b.ReadConfigSource(t.Context(), cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(source.Text, "private-provider-credentials") || !strings.Contains(source.Text, "[redacted:1]") {
		t.Fatal("source editor exposed provider option content")
	}
	draft, err := b.ProposeConfigDraft(t.Context(), source, strings.Replace(source.Text, "recursion yes", "recursion no", 1))
	if err != nil {
		t.Fatal(err)
	}
	assertSettingEdit(t, draft, cfg.MainConfig, strings.Replace(original, "recursion yes", "recursion no", 1))
	if strings.Contains(draft.Preview().Files[0].Text, "private-provider-credentials") {
		t.Fatal("configuration diff exposed provider option content")
	}
}
