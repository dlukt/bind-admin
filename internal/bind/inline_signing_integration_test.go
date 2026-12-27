//go:build bindintegration

package bind

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIsolatedBindInlineSigning(t *testing.T) {
	fixture := isolatedBindConfig(t)
	rndcKey, err := os.ReadFile(filepath.Join(fixture.WorkDir, "rndc.key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := catalogIntegrationConfig(t, fixture.Tools, 19548, rndcKey)
	address := netip.MustParseAddrPort("127.0.0.1:15478")
	internal := DNSViewTarget{View: "internal", Address: address, Source: netip.MustParseAddr("127.0.0.2")}
	shared := DNSViewTarget{View: "shared", Address: address, Source: netip.MustParseAddr("127.0.0.3")}
	public := DNSViewTarget{View: "public", Address: address, Source: netip.MustParseAddr("127.0.0.1")}
	cfg.DNSTargets = []DNSViewTarget{internal, shared, public}
	staticID := ZoneID{View: internal.View, Class: "IN", Name: "inline-static.test."}
	dynamicID := ZoneID{View: internal.View, Class: "IN", Name: "inline-dynamic.test."}
	cfg.DNSUpdateKeys = []DNSUpdateKey{{View: dynamicID.View, Zone: dynamicID.Name, Key: "inline-admin"}}
	journalDir := t.TempDir()
	journal := filepath.Join(journalDir, "unsigned.jnl")
	cfg.ReadRoots = append(cfg.ReadRoots, journalDir)
	staticPath := filepath.Join(cfg.WorkDir, "static.db")
	dynamicPath := filepath.Join(cfg.WorkDir, "dynamic.db")
	const master = "$TTL 300\n@ SOA ns hostmaster 1 60 60 86400 300\n@ NS ns\n" +
		"$INCLUDE \"nameserver.db\"\nwww A 192.0.2.10 ; keep the comment\n"
	const included = "ns A 192.0.2.53\n"
	includePath := filepath.Join(cfg.WorkDir, "nameserver.db")
	writeFile(t, staticPath, master)
	writeFile(t, dynamicPath, master)
	writeFile(t, includePath, included)
	writeFile(t, filepath.Join(cfg.WorkDir, "public.db"), strings.Replace(master, "192.0.2.10", "198.51.100.10", 1))
	var secret [32]byte
	rand.Read(secret[:])
	writeFile(t, filepath.Join(cfg.WorkDir, "update.key"),
		fmt.Sprintf("key \"inline-admin\" { algorithm hmac-sha256; secret \"%s\"; };\n", base64.StdEncoding.EncodeToString(secret[:])))
	b := startCatalogIntegrationNamed(t, cfg, fmt.Sprintf(`
options {
  directory ".";
  listen-on port 15478 { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  dnssec-policy default;
  notify no;
  pid-file "named.pid";
  session-keyfile none;
};
view "internal" {
  match-clients { 127.0.0.2; };
  include "update.key";
  zone "inline-static.test" { type primary; file "static.db"; };
  zone "inline-dynamic.test" {
    type primary;
    file "dynamic.db";
    journal %q;
    allow-transfer { key inline-admin; };
    update-policy { grant inline-admin zonesub A TXT; };
  };
};
view "shared" {
  match-clients { 127.0.0.3; };
  zone "inline-static.test" { in-view "internal"; };
};
view "public" {
  zone "inline-dynamic.test" { type primary; file "public.db"; dnssec-policy none; };
};
`, journal))
	inventory, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	static := requireZone(t, inventory, staticID)
	dynamic := requireZone(t, inventory, dynamicID)
	if !static.HasStaticPrimarySource() || static.IsDynamicPrimary() ||
		dynamic.HasStaticPrimarySource() || !dynamic.IsDynamicPrimary() {
		t.Fatalf("incorrect source selection for inline-signed primaries: static %t, dynamic %t",
			static.HasStaticPrimarySource(), dynamic.IsDynamicPrimary())
	}
	assertInlineSignedAddress(t, internal, staticID.Name, "192.0.2.10")
	assertInlineSignedAddress(t, internal, dynamicID.Name, "192.0.2.10")

	t.Run("static_source_reloads_signed_views", func(t *testing.T) {
		before := assertInlineSerials(t, b, static)
		source, err := b.ReadStaticPrimarySource(t.Context(), inventory, static)
		if err != nil || source.path != staticPath || *source.SOASerial() != before.Serial {
			t.Fatalf("unsigned source path or serial did not match: %v", err)
		}
		change := DraftChange{Zone: staticID, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.11")}}
		readOnly := cfg
		readOnly.WriteRoots = []string{cfg.ManagedZonesDir}
		if _, err := openInstance(t, readOnly).ProposeDraft(t.Context(), change); !errors.Is(err, ErrOutsideRoots) {
			t.Fatalf("static source write without grant = %v", err)
		}
		draft, err := b.ProposeDraft(t.Context(), change)
		if err != nil {
			t.Fatal(err)
		}
		files := draft.CandidateFiles()
		preview := draft.Preview()
		if len(files) != 1 || files[0].Base.Path != staticPath || !slices.Equal(preview.Reload, []ZoneID{staticID}) {
			t.Fatalf("static inline-signing edits = %+v, reload = %v", files, preview.Reload)
		}
		serial := *preview.Zones[0].ProposedSerial
		if !serialAfter(serial, before.Serial) || !serialAfter(serial, *before.SignedSerial) {
			t.Fatalf("planned source serial %d does not advance source %d and signed %d", serial, before.Serial, *before.SignedSerial)
		}
		applied, err := b.ActivateDraft(t.Context(), draft)
		if err != nil || !applied.Validation.Passed() || len(applied.Validation.Checks) != 3 ||
			applied.Activation == nil || applied.Activation.Outcome != "active" || len(applied.Activation.Attempted) != 2 {
			t.Fatalf("static activation = %+v / %+v, %v", applied, applied.Activation, err)
		}
		for _, observation := range applied.Activation.Attempted {
			if !observation.DNSVerified || observation.LoadedSerial == nil || *observation.LoadedSerial != serial ||
				observation.SignedSerial == nil || observation.DNSSerial == nil || *observation.SignedSerial != *observation.DNSSerial {
				t.Fatalf("incorrect inline-signing observation %+v", observation)
			}
		}
		want := strings.NewReplacer("hostmaster 1 ", fmt.Sprintf("hostmaster %d ", serial), "192.0.2.10", "192.0.2.11").Replace(master)
		assertFileText(t, staticPath, want)
		assertFileText(t, includePath, included)
		assertInlineSignedAddress(t, internal, staticID.Name, "192.0.2.11")
		assertInlineSignedAddress(t, shared, staticID.Name, "192.0.2.11")

		source, err = b.ReadStaticPrimarySource(t.Context(), inventory, static)
		if err != nil {
			t.Fatal(err)
		}
		edit, err := b.EditableMasterSource(source, staticPath)
		if err != nil {
			t.Fatal(err)
		}
		_, err = b.ProposeDraft(t.Context(), DraftChange{Zone: staticID, MasterSource: &MasterSourceChange{
			Path: edit.Path, Revision: edit.Revision, Text: edit.Text + "@ TYPE65534 \\# 1 FF\n",
		}})
		if !errors.Is(err, ErrInlineSigningRecord) {
			t.Fatalf("source editor accepted a BIND signing-state record: %v", err)
		}
	})

	t.Run("dynamic_source_updates_through_tsig", func(t *testing.T) {
		before := assertInlineSerials(t, b, dynamic)
		change := DraftChange{Zone: dynamicID, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.12")}}
		wrongView := cfg
		wrongView.DNSTargets = []DNSViewTarget{{View: internal.View, Address: address, Source: public.Source}}
		if _, err := openInstance(t, wrongView).ProposeDraft(t.Context(), change); !errors.Is(err, ErrDynamicTransfer) {
			t.Fatalf("dynamic inline-signing update through wrong view = %v", err)
		}
		for _, typ := range []uint16{dns.TypeRRSIG, dns.TypeDNSKEY, 65534} {
			blocked := DraftChange{Zone: dynamicID, RRsets: []RRsetChange{changeRRset("@", typ, 300)}}
			if _, err := b.ProposeDraft(t.Context(), blocked); !errors.Is(err, ErrDynamicRecord) {
				t.Fatalf("dynamic inline-signing edit for type %d = %v", typ, err)
			}
		}
		for i, ip := range []string{"192.0.2.12", "192.0.2.13"} {
			change.RRsets = []RRsetChange{changeRRset("www", dns.TypeA, 300, ip)}
			draft, err := b.ProposeDraft(t.Context(), change)
			if err != nil {
				t.Fatal(err)
			}
			preview := draft.Preview()
			if len(draft.CandidateFiles()) != 0 || preview.RRsetDiff == nil || len(preview.Reload) != 0 ||
				*preview.Zones[0].ActiveSerial != before.Serial+uint32(i) {
				t.Fatalf("inline-signing DNS UPDATE preview = %+v", preview)
			}
			applied, err := b.ActivateDraft(t.Context(), draft)
			if err != nil || applied.Activation != nil || applied.TransactionID != "" || applied.DNSUpdate == nil ||
				!applied.Validation.Passed() || !serialAfter(*applied.DNSUpdate.Serial, *before.SignedSerial) {
				t.Fatalf("inline-signing DNS UPDATE = %+v, %v", applied, err)
			}
			assertInlineSignedAddress(t, internal, dynamicID.Name, ip)
		}
		source, err := b.ReadDynamicPrimary(t.Context(), dynamicID)
		if err != nil || *source.SOASerial() != before.Serial+2 {
			t.Fatalf("dynamic snapshot does not contain the unsigned journal: %v", err)
		}
		if records := masterSet(t, source, "www."+dynamicID.Name, dns.TypeA).Records; records[0].RData() != "192.0.2.13" {
			t.Fatalf("unsigned journal records = %+v", records)
		}
		if _, err := os.Stat(journal); err != nil {
			t.Fatal(err)
		}
		assertFileText(t, dynamicPath, master)
		assertFileText(t, includePath, included)
		assertDNSAddress(t, b, ZoneID{View: "public", Class: "IN", Name: dynamicID.Name}, "198.51.100.10")

		restricted := cfg
		restricted.ReadRoots = []string{cfg.WorkDir}
		if _, err := openInstance(t, restricted).ReadDynamicPrimary(t.Context(), dynamicID); !errors.Is(err, ErrOutsideRoots) {
			t.Fatalf("dynamic snapshot accessed a journal outside its read roots: %v", err)
		}
	})
}

func assertInlineSerials(t *testing.T, b *Instance, zone Zone) ZoneStatus {
	t.Helper()
	status, err := b.ZoneStatus(t.Context(), zone)
	if err != nil || !status.Signed || status.InlineSigned == nil || !*status.InlineSigned ||
		status.SignedSerial == nil || !serialAfter(*status.SignedSerial, status.Serial) {
		t.Fatalf("expected separate unsigned and signed serials: %+v, %v", status, err)
	}
	return status
}

// Verify the RRSIG against the new answer and the published DNSKEY. A leftover
// signature over the earlier RRset cannot satisfy this check.
func assertInlineSignedAddress(t *testing.T, target DNSViewTarget, zone, ip string) {
	t.Helper()
	client := dns.Client{Net: "tcp", Timeout: time.Second, Dialer: &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: target.Source.AsSlice()},
	}}
	query := func(name string, typ uint16) *dns.Msg {
		request := new(dns.Msg).SetQuestion(name, typ)
		request.RecursionDesired = false
		request.SetEdns0(1232, true)
		reply, _, err := client.ExchangeContext(t.Context(), request, target.Address.String())
		if err != nil || !reply.Authoritative || reply.Rcode != dns.RcodeSuccess {
			return &dns.Msg{}
		}
		return reply
	}
	owner := "www." + zone
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		answer := query(owner, dns.TypeA)
		records := matchingAnswer(answer, owner, dns.ClassINET, dns.TypeA)
		if len(records) != 1 || records[0].(*dns.A).A.String() != ip {
			continue
		}
		keys := matchingAnswer(query(zone, dns.TypeDNSKEY), zone, dns.ClassINET, dns.TypeDNSKEY)
		for _, rr := range matchingAnswer(answer, owner, dns.ClassINET, dns.TypeRRSIG) {
			signature := rr.(*dns.RRSIG)
			for _, key := range keys {
				if signature.TypeCovered == dns.TypeA && signature.Verify(key.(*dns.DNSKEY), records) == nil {
					return
				}
			}
		}
	}
	t.Fatalf("BIND did not publish a valid RRSIG for %s A %s in %s", owner, ip, target.View)
}
