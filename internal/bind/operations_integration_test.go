//go:build bindintegration

package bind

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestIsolatedBindOperations(t *testing.T) {
	cfg := isolatedBindConfig(t)
	destination := netip.MustParseAddrPort("127.0.0.1:15353")
	cfg.DNSTargets = []DNSViewTarget{
		{View: "internal", Address: destination, Source: netip.MustParseAddr("127.0.0.2")},
		{View: "public", Address: destination, Source: netip.MustParseAddr("127.0.0.1")},
	}
	b := openInstance(t, cfg)
	actions, err := b.CacheActions(t.Context())
	if err != nil || !slices.Equal(actions, []CacheAction{FlushCache, FlushCacheName, FlushCacheTree}) {
		t.Fatalf("cache actions = %v, %v", actions, err)
	}
	public, err := b.QueryDNS(t.Context(), "public", "IN", "WWW.example.test", "A")
	if err != nil || public.Target.Address != destination || public.Name != "www.example.test." ||
		public.Code != "NOERROR" || !public.Authoritative || !strings.Contains(strings.Join(public.Answer, "\n"), "198.51.100.10") {
		t.Fatalf("public diagnostic = %+v, %v", public, err)
	}
	missing, err := b.QueryDNS(t.Context(), "internal", "IN", "missing.example.test.", "A")
	if err != nil || missing.Code != "NXDOMAIN" || len(missing.Answer) != 0 || len(missing.Authority) == 0 {
		t.Fatalf("negative diagnostic = %+v, %v", missing, err)
	}
	if _, err := b.QueryDNS(t.Context(), "shared", "IN", "www.example.test.", "A"); !errors.Is(err, ErrDraftDNSTarget) {
		t.Fatalf("unconfigured explicit DNS view = %v", err)
	}
	if _, err := b.QueryDNS(t.Context(), "internal", "IN", "example.test.", "TYPE252"); !errors.Is(err, ErrOperationInput) {
		t.Fatalf("transfer presented as a diagnostic = %v", err)
	}

	validation, err := b.CheckConfiguration(t.Context())
	if err != nil || !validation.Passed() || len(validation.Checks) != 2 {
		t.Fatalf("configuration check = %+v, %v", validation, err)
	}
	path := filepath.Join(cfg.WorkDir, "conf", "internal-zones.conf")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const hidden = "check-diagnostic-private-token"
	writeFile(t, path, string(original)+hidden+" yes;\n")
	validation, err = b.Reconfigure(t.Context())
	if !errors.Is(err, ErrDraftValidation) || len(validation.Checks) != 1 || validation.Checks[0].Passed ||
		len(validation.Checks[0].Diagnostics) != 1 || validation.Checks[0].Diagnostics[0].Source.File != path ||
		strings.Contains(fmt.Sprint(validation), hidden) {
		t.Fatalf("invalid configuration = %+v, %v", validation, err)
	}

	id := ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	before, err := b.QueryDNS(t.Context(), id.View, id.Class, id.Name, "SOA")
	if err != nil || len(before.Answer) != 1 {
		t.Fatalf("original SOA = %+v, %v", before, err)
	}
	live, err := dns.NewRR(before.Answer[0])
	if err != nil {
		t.Fatal(err)
	}
	serial := live.(*dns.SOA).Serial + 1
	master := filepath.Join(cfg.ManagedZonesDir, "internal.db")
	writeFile(t, master, fmt.Sprintf(`$TTL 300
@ IN SOA ns.example.test. hostmaster.example.test. %d 1h 15m 1w 5m
@ IN NS ns.example.test.
ns IN A 192.0.2.53
www IN A 192.0.2.58
`, serial))
	created := filepath.Join(cfg.ManagedZonesDir, "operations.db")
	writeFile(t, created, serialFixtureMaster("117"))
	writeFile(t, path, string(original)+`zone "operations.test" { type primary; file "zones/operations.db"; };`+"\n")
	validation, err = b.Reconfigure(t.Context())
	if err != nil || !validation.Passed() {
		t.Fatalf("reconfigure = %+v, %v", validation, err)
	}
	createdQuery, err := b.QueryDNS(t.Context(), id.View, id.Class, "operations.test.", "SOA")
	if err != nil || len(createdQuery.Answer) != 1 || !strings.Contains(createdQuery.Answer[0], " 117 ") {
		t.Fatalf("reconfigure did not load new zone = %+v, %v", createdQuery, err)
	}
	afterReconfigure, err := b.QueryDNS(t.Context(), id.View, id.Class, id.Name, "SOA")
	if err != nil || !slices.Equal(before.Answer, afterReconfigure.Answer) {
		t.Fatalf("reconfigure reloaded an existing masterfile = %+v, %v", afterReconfigure, err)
	}
	result, err := b.ReloadPrimary(t.Context(), id)
	if err != nil || result.Zone != id || len(result.Validation.Checks) != 1 || !result.Validation.Checks[0].Passed || result.Serial == nil || *result.Serial != serial {
		t.Fatalf("targeted reload = %+v, %v", result, err)
	}
	assertDNSAddress(t, b, id, "192.0.2.58")
	assertDNSAddress(t, b, ZoneID{View: "public", Class: "IN", Name: id.Name}, "198.51.100.10")
	if got, err := b.ReloadPrimary(t.Context(), ZoneID{View: "shared", Class: "IN", Name: id.Name}); !errors.Is(err, ErrNotStaticPrimary) || got.Zone != (ZoneID{}) {
		t.Fatalf("reload directed to shared alias = %+v, %v", got, err)
	}
	if _, err := b.Flush(t.Context(), FlushCache, "internal", ""); err != nil {
		t.Fatal(err)
	}
	for _, action := range []CacheAction{FlushCacheName, FlushCacheTree} {
		if result, err := b.Flush(t.Context(), action, "internal", "www.example.test"); err != nil || result != "www.example.test." {
			t.Fatalf("%s = %q, %v", action, result, err)
		}
	}
	cfg.RNDC.Port = 19531
	readOnly := openInstance(t, cfg)
	if _, err := readOnly.Flush(t.Context(), FlushCache, "internal", ""); err == nil {
		t.Fatal("read-only RNDC cache flush succeeded")
	}
}
