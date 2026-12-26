//go:build bindintegration

package bind

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestIsolatedBindConfigurationSource(t *testing.T) {
	cfg := isolatedBindConfig(t)
	cfg.WriteRoots = []string{cfg.WorkDir}
	b := openInstance(t, cfg)
	path := filepath.Join(cfg.WorkDir, "conf", "options.conf")
	source, err := b.ReadConfigSource(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	before := source.projection.original
	key, err := b.ReadConfigSource(t.Context(), filepath.Join(cfg.WorkDir, "rndc.key"))
	if err != nil {
		t.Fatal(err)
	}
	if raw := key.projection.original; raw == key.Text || !strings.Contains(key.Text, "[redacted:1]") {
		t.Fatal("the isolated RNDC key was not masked")
	}

	invalid := strings.Replace(source.Text, "recursion no;", "private-unknown-config-option yes;", 1)
	draft, err := b.ProposeConfigDraft(t.Context(), source, invalid)
	if err != nil {
		t.Fatal(err)
	}
	checks, err := b.ValidateDraft(t.Context(), draft)
	line := strings.Count(invalid[:strings.Index(invalid, "private-unknown-config-option")], "\n") + 1
	if err != nil || checks.Passed() || len(checks.Checks) != 1 || !slices.ContainsFunc(checks.Checks[0].Diagnostics, func(d DraftDiagnostic) bool {
		return d.Source.File == path && d.Source.Line == line && d.Message == "unknown option"
	}) {
		t.Fatalf("expected a safe BIND diagnostic for the included file, got %+v, %v", checks, err)
	}
	assertFileText(t, path, before)

	const version = "config-source-editor-fixture"
	const addition = ` version "` + version + `";`
	text := strings.Replace(source.Text, "session-keyfile /* [redacted:1] */;", "session-keyfile /* [redacted:1] */;"+addition, 1)
	draft, err = b.ProposeConfigDraft(t.Context(), source, text)
	if err != nil {
		t.Fatal(err)
	}
	checks, err = b.ValidateDraft(t.Context(), draft)
	if err != nil || !checks.Passed() {
		t.Fatalf("BIND rejected a valid configuration source edit: %+v, %v", checks, err)
	}
	result, err := b.ActivateDraft(t.Context(), draft)
	if err != nil || result.Activation == nil || result.Activation.Outcome != "active" {
		t.Fatalf("configuration reconfigure failed: %+v, %v", result, err)
	}
	assertFileText(t, path, strings.Replace(before, "session-keyfile none;", "session-keyfile none;"+addition, 1))
	target := DNSViewTarget{Address: netip.MustParseAddrPort("127.0.0.1:15353")}
	reply, err := queryView(t.Context(), target, dns.ClassCHAOS, "version.bind.", dns.TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	var textAnswer string
	for _, rr := range reply.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			textAnswer = strings.Join(txt.Txt, "")
		}
	}
	if textAnswer != version {
		t.Fatalf("BIND served version.bind %q, want %q", textAnswer, version)
	}
}
