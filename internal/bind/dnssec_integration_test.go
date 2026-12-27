//go:build bindintegration

package bind

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestIsolatedBindDNSSEC(t *testing.T) {
	fixture := isolatedBindConfig(t)
	rndcKey, err := os.ReadFile(filepath.Join(fixture.WorkDir, "rndc.key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := catalogIntegrationConfig(t, fixture.Tools, 19558, rndcKey)
	const view = "internal dns"
	const name = "dnssec.test."
	internal := DNSViewTarget{View: view, Class: "IN", Address: netip.MustParseAddrPort("127.0.0.1:15488"), Source: netip.MustParseAddr("127.0.0.2")}
	public := DNSViewTarget{View: "public", Class: "IN", Address: internal.Address, Source: netip.MustParseAddr("127.0.0.1")}
	cfg.DNSTargets = []DNSViewTarget{internal, public}
	internalKeys, publicKeys := t.TempDir(), t.TempDir()
	policyPath := filepath.Join(cfg.WorkDir, "dnssec.conf")
	const policy = `// retain the first comment
dnssec-policy "site-policy" {
  dnskey-ttl /* keep DNSKEY TTL comment */ 300;
  keys { ksk lifetime unlimited algorithm ecdsap256sha256; zsk lifetime 30d algorithm ecdsap256sha256; };
  max-zone-ttl 3600;
  manual-mode no;
  nsec3param iterations 0 optout no salt-length 0;
};
// retain the last comment
`
	writeFile(t, policyPath, policy)
	const master = "$TTL 300\n@ SOA ns hostmaster 1 60 60 86400 300\n@ NS ns\nns A 192.0.2.53\nwww A 192.0.2.53\n"
	for _, file := range []string{"internal.db", "public.db"} {
		writeFile(t, filepath.Join(cfg.WorkDir, file), master)
	}
	b := startCatalogIntegrationNamed(t, cfg, fmt.Sprintf(`
options {
  directory ".";
  listen-on port 15488 { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation auto;
  notify no;
  pid-file "named.pid";
  session-keyfile none;
};
include "dnssec.conf";
view "internal dns" {
  match-clients { 127.0.0.2; };
  zone "dnssec.test" { type primary; file "internal.db"; key-directory %q; };
};
view "public" {
  zone "dnssec.test" { type primary; file "public.db"; key-directory %q; dnssec-policy "site-policy"; };
};
`, internalKeys, publicKeys))

	find := func(instance *Instance, kind, scopeName, setting string, configured bool) (*ConfigSettings, int, int) {
		t.Helper()
		settings, err := instance.ConfigSettings(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for i, scope := range settings.Scopes {
			if scope.Kind == kind && scope.Name == scopeName {
				return settings, i, findSetting(t, settings, i, setting, configured)
			}
		}
		t.Fatalf("no settings scope for %s %s", kind, scopeName)
		return nil, 0, 0
	}
	apply := func(draft *Draft) {
		t.Helper()
		result, err := b.ActivateDraft(t.Context(), draft)
		if err != nil || !result.Validation.Passed() || result.Activation == nil || result.Activation.Outcome != "active" {
			t.Fatalf("failed to apply DNSSEC settings: %+v, %v", result, err)
		}
	}
	reject := func(draft *Draft, file, diagnostic string) {
		t.Helper()
		result, err := b.ValidateDraft(t.Context(), draft)
		if err != nil || result.Passed() || len(result.Checks) == 0 || !slices.ContainsFunc(result.Checks[0].Diagnostics, func(diag DraftDiagnostic) bool {
			return diag.Source.File == file && diag.Source.Line > 0 && strings.Contains(diag.Message, diagnostic)
		}) {
			t.Fatalf("expected a positioned diagnostic from %s for %q: %+v, %v", file, diagnostic, result, err)
		}
	}

	settings, scope, index := find(b, ConfigDNSSECPolicyScope, "", dnssecPolicyDirective, true)
	row, _ := settings.Setting(scope, index)
	if row.Source.File != policyPath || row.Label != "site-policy" || !row.Editable {
		t.Fatalf("existing DNSSEC policy not exposed in settings: %+v", row)
	}
	invalid := ConfigSettingInput{Entries: row.Value.Entries + "\nunsupported-t43-option yes;"}
	reject(prepareSettingDraft(t, settings, scope, index, invalid), policyPath, "unknown option")
	source, err := settings.ReadSource(scope, index)
	if err != nil {
		t.Fatal(err)
	}
	injected := ConfigSettingInput{Entries: row.Value.Entries + "\ninclude \"/outside.conf\";"}
	if _, err := settings.ProposeDraft(t.Context(), source, scope, index, injected); !errors.Is(err, ErrConfigSettingValue) {
		t.Fatalf("DNSSEC policy allowed an include through the form: %v", err)
	}
	const anchor = "\"global-anchor.test.\" static-ds 12460 13 2 \"8C33DE893BF4F4EC0A680FD69F7B4806F56837B04A0D75FBDE4942464D49B7DB\";"
	const initialDS = "\"managed-anchor.test.\" initial-ds 12460 13 2 \"8C33DE893BF4F4EC0A680FD69F7B4806F56837B04A0D75FBDE4942464D49B7DB\";"
	const staticKey = "\"static-key.test.\" static-key 257 3 13 \"N+cHFelgTic2jKATDygGDojID/qWxPpf+ZEIyjnxpuBhPqVfQMAC5ottGep14WrvS8UOXQqrSUfTbFXr20M6EQ==\";"
	const initialKey = "\"initial-key.test.\" initial-key 257 3 13 \"N+cHFelgTic2jKATDygGDojID/qWxPpf+ZEIyjnxpuBhPqVfQMAC5ottGep14WrvS8UOXQqrSUfTbFXr20M6EQ==\";"
	apply(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{
		Entries: strings.Replace(row.Value.Entries, "dnskey-ttl 300", "dnskey-ttl 600", 1),
	}))
	assertFileText(t, policyPath, strings.Replace(policy, "comment */ 300", "comment */ 600", 1))

	settings, scope, index = find(b, ConfigTrustAnchorsScope, "", "trust-anchors", false)
	reject(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{
		Entries: strings.Replace(anchor, "8C33DE", "badHEX", 1),
	}), cfg.MainConfig, "bad hex encoding")
	apply(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Entries: anchor + "\n" + staticKey}))
	settings, scope, index = find(b, ConfigViewScope, view, "trust-anchors", false)
	apply(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Entries: initialDS + "\n" + initialKey}))
	settings, scope, index = find(b, ConfigOptionsScope, "", "dnssec-validation", true)
	apply(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Value: "yes"}))
	viewArg, _ := statusViewArgument(view)
	roots, err := b.runRNDC(t.Context(), "secroots", "-", viewArg)
	if err != nil || !strings.Contains(roots, "global-anchor.test/") || !strings.Contains(roots, "static-key.test/") ||
		!strings.Contains(roots, "managed-anchor.test/") || !strings.Contains(roots, "initial-key.test/") {
		t.Fatalf("BIND did not load the global and per-view trust anchors: %q, %v", roots, err)
	}
	roots, err = b.runRNDC(t.Context(), "secroots", "-", "public")
	if err != nil || !strings.Contains(roots, "global-anchor.test/") || strings.Contains(roots, "managed-anchor.test/") {
		t.Fatalf("BIND loaded the wrong anchors in the other view: %q, %v", roots, err)
	}

	restricted := cfg
	restricted.WriteRoots = []string{cfg.ManagedZonesDir}
	blocked, scope, index := find(openInstance(t, restricted), ConfigTrustAnchorsScope, "", "trust-anchors", true)
	if _, err := blocked.ReadSource(scope, index); !errors.Is(err, ErrConfigSettingTarget) {
		t.Fatalf("trust anchor source without write grant: %v", err)
	}

	settings, scope, index = find(b, ConfigZoneScope, "dnssec.test", dnssecPolicyDirective, false)
	reject(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Value: "unknown-policy"}), cfg.MainConfig, "no matching dnssec-policy config")
	apply(prepareSettingDraft(t, settings, scope, index, ConfigSettingInput{Value: "site-policy"}))
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	zone := requireZone(t, inventory, ZoneID{View: view, Class: "IN", Name: name})
	if !zone.InlineSigning || !zone.HasStaticPrimarySource() {
		t.Fatalf("wrong policy-derived source mode for %v", zone.ID)
	}
	assertInlineSignedAddress(t, internal, name, "192.0.2.53")
	live := assertInlineSerials(t, b, zone)
	if live.Serial != 1 || live.KeyMode != "automatic" {
		t.Fatalf("unsigned source or key maintenance state: %+v", live)
	}
	state, err := b.DNSSECKeyStatus(t.Context(), zone)
	if err != nil || state.Policy != "site-policy" || len(state.Keys) != 2 {
		t.Fatalf("live key policy status = %+v, %v", state, err)
	}
	signing, err := b.DNSSECSigningStatus(t.Context(), zone)
	if err != nil || len(signing) == 0 {
		t.Fatalf("live signing progress = %+v, %v", signing, err)
	}
	assertNamedDSExport(t, b, inventory, internal, zone, state)
	assertFileText(t, filepath.Join(cfg.WorkDir, "internal.db"), master)

	wrong := cfg
	wrong.DNSTargets = []DNSViewTarget{{View: view, Class: "IN", Address: public.Address, Source: public.Source}}
	if _, err := openInstance(t, wrong).ExportDS(t.Context(), inventory, zone); !errors.Is(err, ErrDraftDNSAnswer) {
		t.Fatalf("export through the wrong DNS view = %v", err)
	}
}

func assertNamedDSExport(t *testing.T, b *Instance, inventory *Inventory, target DNSViewTarget, zone Zone, state DNSSECPolicyStatus) {
	t.Helper()
	records, err := b.ExportDS(t.Context(), inventory, zone)
	if err != nil || len(records) != 1 || records[0].DigestType != dns.SHA256 ||
		!slices.ContainsFunc(state.Keys, func(key DNSSECKeyState) bool {
			return key.Tag == records[0].KeyTag && key.Role == "KSK" && key.Published != nil && *key.Published
		}) {
		t.Fatalf("DS export = %+v, %v", records, err)
	}
	keyset, err := authoritativeApex(t.Context(), target, zone.ID, dns.ClassINET, dns.TypeDNSKEY)
	if err != nil {
		t.Fatal(err)
	}
	var published strings.Builder
	for _, rr := range keyset {
		fmt.Fprintln(&published, rr)
	}
	cmd := exec.CommandContext(t.Context(), "dnssec-dsfromkey", "-2", "-f", "-", zone.ID.Name)
	cmd.Stdin = strings.NewReader(published.String())
	want, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("dnssec-dsfromkey failed: %v, %s", err, want)
	}
	rr, err := dns.NewRR(string(want))
	expected, ok := rr.(*dns.DS)
	if err != nil || !ok || expected.KeyTag != records[0].KeyTag || expected.Algorithm != records[0].Algorithm ||
		!strings.EqualFold(expected.Digest, records[0].Digest) {
		t.Fatalf("DS export %+v differs from dnssec-dsfromkey %q", records, want)
	}
}
