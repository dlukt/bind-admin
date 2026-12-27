//go:build bindintegration

package bind

import (
	"net/netip"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIsolatedBindStructuredSettings(t *testing.T) {
	cfg := isolatedBindConfig(t)
	cfg.WriteRoots = []string{cfg.WorkDir}
	b := openInstance(t, cfg)
	settings, err := b.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !settings.Supported || !settings.HTTP {
		t.Fatalf("test BIND %s should support the DNS over HTTPS forms", settings.Version)
	}
	validate := func(scope int, name string, configured bool, input ConfigSettingInput) *Draft {
		t.Helper()
		index := findSetting(t, settings, scope, name, configured)
		draft := prepareSettingDraft(t, settings, scope, index, input)
		checks, err := b.ValidateDraft(t.Context(), draft)
		if err != nil || !checks.Passed() || len(checks.Checks) == 0 {
			t.Fatalf("BIND %s rejected %s: %+v, %v", settings.Version, name, checks, err)
		}
		return draft
	}
	validate(0, "listen-on", false, ConfigSettingInput{Port: "18853", TLS: "ephemeral", Entries: "127.0.0.1;"})
	validate(0, "listen-on-v6", false, ConfigSettingInput{Port: "18443", TLS: "ephemeral", HTTP: "default", Entries: "::1;"})
	validate(0, "listen-on", false, ConfigSettingInput{Port: "18080", Proxy: "plain", TLS: "none", HTTP: "default", Entries: "127.0.0.1;"})
	validate(0, "allow-proxy", false, ConfigSettingInput{Entries: "localhost;"})
	validate(0, "forwarders", false, ConfigSettingInput{
		TLS: "ephemeral", Entries: "192.0.2.53 port 853;\n2001:db8::53 port 853;",
	})
	validate(len(settings.Scopes)-2, "acl", false, ConfigSettingInput{Name: "new-site", Entries: "127.0.0.0/8;"})
	validate(len(settings.Scopes)-1, "view", false, ConfigSettingInput{Name: "unmatched", Class: "IN", Entries: "none;"})
	for index, scope := range settings.Scopes {
		if scope.Kind == ConfigViewScope && scope.Name == "internal" {
			validate(index, "allow-recursion", false, ConfigSettingInput{Entries: "localhost;"})
		}
	}

	path := filepath.Join(cfg.WorkDir, "conf", "options.conf")
	index := findSetting(t, settings, 0, "forwarders", false)
	invalid := prepareSettingDraft(t, settings, 0, index, ConfigSettingInput{Entries: "forwarder.example;"})
	checks, err := b.ValidateDraft(t.Context(), invalid)
	if err != nil || checks.Passed() || len(checks.Checks) == 0 || !slices.ContainsFunc(checks.Checks[0].Diagnostics, func(diag DraftDiagnostic) bool {
		return diag.Source.File == path && diag.Source.Line > 0
	}) {
		t.Fatalf("expected a positioned BIND diagnostic for invalid forwarder: %+v, %v", checks, err)
	}
	original, err := b.ReadConfigSource(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	activate := func(draft *Draft) {
		t.Helper()
		result, err := b.ActivateDraft(t.Context(), draft)
		if err != nil || result.Activation == nil || result.Activation.Outcome != "active" {
			t.Fatalf("configuration reconfigure failed: %+v, %v", result, err)
		}
	}
	activate(validate(0, "listen-on", false, ConfigSettingInput{Port: "15354", Entries: "127.0.0.1;"}))
	target := DNSViewTarget{Address: netip.MustParseAddrPort("127.0.0.1:15354"), Source: netip.MustParseAddr("127.0.0.2")}
	deadline := time.Now().Add(5 * time.Second)
	for {
		reply, err := queryView(t.Context(), target, dns.ClassINET, "www.example.test.", dns.TypeA)
		if err == nil && len(reply.Answer) == 1 {
			if answer, ok := reply.Answer[0].(*dns.A); ok && answer.A.String() == "192.0.2.10" {
				break
			}
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("BIND did not serve the internal view through the new listener: %+v, %v", reply, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	current, err := b.ReadConfigSource(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	restore, err := b.ProposeConfigDraft(t.Context(), current, original.Text)
	if err != nil {
		t.Fatal(err)
	}
	activate(restore)
	assertFileText(t, path, original.projection.original)
}
