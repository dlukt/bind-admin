//go:build bindintegration

package bind

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

func TestIsolatedBindCatalogAndResponsePolicy(t *testing.T) {
	fixture := isolatedBindConfig(t)
	rndcKey, err := os.ReadFile(filepath.Join(fixture.WorkDir, "rndc.key"))
	if err != nil {
		t.Fatal(err)
	}
	primaryCfg := catalogIntegrationConfig(t, fixture.Tools, 19546, rndcKey)
	writeFile(t, filepath.Join(primaryCfg.WorkDir, "catalog.db"), `$TTL 60
@       SOA invalid. invalid. (42 60 60 600 60)
@       NS  invalid.
version TXT "2"
entry.zones PTR member.test.
`)
	writeFile(t, filepath.Join(primaryCfg.WorkDir, "member.db"), `$TTL 60
@       SOA ns.member.test. invalid. (77 60 60 600 60)
@       NS  ns.member.test.
ns      A   192.0.2.53
www     A   192.0.2.21
config  A   192.0.2.22
`)
	primary := startCatalogIntegrationNamed(t, primaryCfg, `
options {
  directory ".";
  listen-on port 15476 { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  notify no;
  allow-transfer { localhost; };
  pid-file "named.pid";
  session-keyfile none;
};
zone "catalog.test" { type primary; file "catalog.db"; };
zone "member.test" { type primary; file "member.db"; };
`)
	primaryTarget := DNSViewTarget{Address: netip.MustParseAddrPort("127.0.0.1:15476")}
	waitCatalogPolicyAnswer(t, primaryTarget, "www.member.test.", dns.TypeA, false, dns.RcodeSuccess, "192.0.2.21")

	consumerCfg := catalogIntegrationConfig(t, fixture.Tools, 19547, rndcKey)
	consumerTarget := DNSViewTarget{
		View: "consumer", Address: netip.MustParseAddrPort("127.0.0.1:15477"), Source: netip.MustParseAddr("127.0.0.2"),
	}
	consumerCfg.DNSTargets = []DNSViewTarget{consumerTarget}
	const policyConfig = `response-policy {
    zone "policy.test" policy disabled min-update-interval 0;
} qname-wait-recurse no;
`
	policyPath := filepath.Join(consumerCfg.WorkDir, "policy.conf")
	writeFile(t, policyPath, policyConfig)
	writeFile(t, filepath.Join(consumerCfg.WorkDir, "policy.db"), `$TTL 60
@  SOA invalid. invalid. (9 60 60 600 60)
@  NS  invalid.
config.member.test CNAME .
`)
	consumer := startCatalogIntegrationNamed(t, consumerCfg, `
options {
  directory ".";
  listen-on port 15477 { 127.0.0.1; };
  listen-on-v6 { none; };
  dnssec-validation no;
  notify no;
  pid-file "named.pid";
  session-keyfile none;
};
view "consumer" {
  match-clients { 127.0.0.2; };
  allow-recursion { 127.0.0.2; };
  catalog-zones {
    zone "catalog.test"
      default-primaries { 127.0.0.1 port 15476; }
      in-memory yes
      min-update-interval 0;
  };
  zone "catalog.test" {
    type secondary;
    primaries { 127.0.0.1 port 15476; };
    file "catalog.raw";
    allow-transfer { 127.0.0.2; };
  };
  zone "policy.test" {
    type primary;
    file "policy.db";
    allow-query { none; };
  };
  include "policy.conf";
};
view "other" { match-clients { any; }; recursion no; };
`)
	inventory, err := consumer.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalogID := ZoneID{"consumer", "IN", "catalog.test."}
	memberID := ZoneID{"consumer", "IN", "member.test."}
	policyID := ZoneID{"consumer", "IN", "policy.test."}
	refs := inventory.CatalogZones()
	if len(refs) != 1 || refs[0].ID != catalogID || len(inventory.FindZones(memberID)) != 0 {
		t.Fatalf("member must come from the catalog, declarations = %+v, catalog references = %+v", inventory.FindZones(memberID), refs)
	}
	waitCatalogPolicyAnswer(t, consumerTarget, "www.member.test.", dns.TypeA, false, dns.RcodeSuccess, "192.0.2.21")
	if status, err := consumer.ZoneStatus(t.Context(), Zone{ID: memberID, Zone: namedzone.Zone{Type: namedzone.ZoneSecondary}}); err != nil || status.Serial != 77 {
		t.Fatalf("catalog did not install the transferred secondary in consumer: %+v, %v", status, err)
	}
	if status, err := primary.ZoneStatus(t.Context(), Zone{ID: ZoneID{DefaultView, "IN", memberID.Name}, Zone: namedzone.Zone{Type: namedzone.ZonePrimary}}); err != nil || status.Serial != 77 {
		t.Fatalf("unexpected publisher serial: %+v, %v", status, err)
	}
	catalog := requireZone(t, inventory, catalogID)
	if _, err := consumer.runRNDC(t.Context(), "sync", catalogID.Name, catalogID.Class, catalogID.View); err != nil {
		t.Fatal(err)
	}
	snapshot, err := consumer.ReadCatalog(t.Context(), inventory.WorkingDirectory, catalog)
	if err != nil || snapshot.Serial != 42 || snapshot.Version != "2" || snapshot.File != filepath.Join(consumerCfg.WorkDir, "catalog.raw") ||
		len(snapshot.Members) != 1 || snapshot.Members[0].Name != memberID.Name ||
		snapshot.Members[0].Owner != "entry.zones.catalog.test." || snapshot.Members[0].Source.File != "" {
		t.Fatalf("catalog transfer snapshot = %+v, %v", snapshot, err)
	}
	// The same view can supply membership when the declaration omits a
	// saved copy. AXFR uses the configured local source address.
	catalog.MasterFile = nil
	if live, err := consumer.ReadCatalog(t.Context(), inventory.WorkingDirectory, catalog); err != nil || live.File != "" ||
		live.Serial != snapshot.Serial || !slices.EqualFunc(live.Members, snapshot.Members, sameCatalogMember) {
		t.Fatalf("live catalog snapshot = %+v, %v", live, err)
	}
	if id, err := consumer.ControlZoneTransfer(t.Context(), catalogID, namedzone.ZoneSecondary, RefreshZone); err != nil || id != catalogID {
		t.Fatalf("targeted catalog refresh = %v, %v", id, err)
	}

	waitCatalogPolicyAnswer(t, consumerTarget, policyID.Name, dns.TypeSOA, false, dns.RcodeRefused, "")
	waitCatalogPolicyAnswer(t, consumerTarget, "config.member.test.", dns.TypeA, true, dns.RcodeSuccess, "192.0.2.22")
	settings, err := consumer.ConfigSettings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	index := findSetting(t, settings, 1, responsePolicyDirective, true)
	row, _ := settings.Setting(1, index)
	invalid := row.Value
	invalid.Entries = strings.Replace(invalid.Entries, "policy.test", "undefined-policy.test", 1)
	bad := prepareSettingDraft(t, settings, 1, index, invalid)
	if checks, err := consumer.ValidateDraft(t.Context(), bad); err != nil || checks.Passed() || len(checks.Checks) != 1 {
		t.Fatalf("BIND accepted an undefined response policy zone: %+v, %v", checks, err)
	}

	change := row.Value
	change.Entries = strings.Replace(change.Entries, "policy disabled", "policy given", 1)
	draft := prepareSettingDraft(t, settings, 1, index, change)
	if preview := draft.Preview(); !preview.Reconfigure || !slices.Equal(preview.ResponsePolicyZones, []ZoneID{policyID}) {
		t.Fatalf("response policy setting preview = %+v", preview)
	}
	assertFileText(t, policyPath, policyConfig)
	if result, err := consumer.ActivateDraft(t.Context(), draft); err != nil || !result.Validation.Passed() ||
		result.Activation == nil || result.Activation.Outcome != "active" {
		t.Fatalf("response policy configuration activation = %+v / %+v, %v", result, result.Activation, err)
	}
	assertFileText(t, policyPath, strings.Replace(policyConfig, "policy disabled", "policy given", 1))
	waitCatalogPolicyAnswer(t, consumerTarget, "config.member.test.", dns.TypeA, true, dns.RcodeNameError, "")
	waitCatalogPolicyAnswer(t, consumerTarget, "www.member.test.", dns.TypeA, true, dns.RcodeSuccess, "192.0.2.21")

	records, err := consumer.ProposeDraft(t.Context(), DraftChange{
		Zone: policyID, RRsets: []RRsetChange{changeRRset("www.member.test", dns.TypeCNAME, 60, ".")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if preview := records.Preview(); !slices.Equal(preview.Reload, []ZoneID{policyID}) ||
		!slices.Equal(preview.ResponsePolicyZones, []ZoneID{policyID}) {
		t.Fatalf("policy data preview = %+v", preview)
	}
	assertProposedSerial(t, records.Preview(), policyID, 10)
	result, err := consumer.ActivateDraft(t.Context(), records)
	if err != nil || !result.Validation.Passed() || len(result.Validation.Checks) != 3 ||
		result.Activation == nil || result.Activation.Outcome != "active" || len(result.Activation.Attempted) != 1 {
		t.Fatalf("policy data activation = %+v / %+v, %v", result, result.Activation, err)
	}
	observed := result.Activation.Attempted[0]
	if observed.Zone != policyID || observed.LoadedSerial == nil || *observed.LoadedSerial != 10 ||
		!observed.ResponsePolicy || observed.DNSVerified {
		t.Fatalf("policy serial was not verified through the consumer control channel: %+v", observed)
	}
	waitCatalogPolicyAnswer(t, consumerTarget, "www.member.test.", dns.TypeA, true, dns.RcodeNameError, "")
	waitCatalogPolicyAnswer(t, consumerTarget, policyID.Name, dns.TypeSOA, false, dns.RcodeRefused, "")
	waitCatalogPolicyAnswer(t, primaryTarget, "www.member.test.", dns.TypeA, false, dns.RcodeSuccess, "192.0.2.21")
}

func catalogIntegrationConfig(t *testing.T, tools Tools, controlPort uint16, key []byte) Config {
	t.Helper()
	cfg := testConfig(t)
	cfg.Tools = tools
	cfg.ReadRoots = []string{cfg.WorkDir}
	cfg.WriteRoots = []string{cfg.WorkDir, cfg.ManagedZonesDir}
	cfg.RNDC = RNDCConfig{KeyFile: filepath.Join(cfg.WorkDir, "rndc.key"), Server: "127.0.0.1", Port: controlPort}
	writeFile(t, cfg.RNDC.KeyFile, string(key))
	return cfg
}

func startCatalogIntegrationNamed(t *testing.T, cfg Config, config string) *Instance {
	t.Helper()
	writeFile(t, cfg.MainConfig, fmt.Sprintf(`include "rndc.key";
controls { inet 127.0.0.1 port %d allow { 127.0.0.1; } keys { "bind-test"; }; };
`, cfg.RNDC.Port)+config)
	logPath := filepath.Join(cfg.WorkDir, "named.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), cfg.Tools.Named, "-g", "-n", "1", "-c", cfg.MainConfig)
	cmd.Dir, cmd.Stdout, cmd.Stderr = cfg.WorkDir, log, log
	err = cmd.Start()
	_ = log.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			output, _ := os.ReadFile(logPath)
			lines := strings.Split(string(output), "\n")
			t.Logf("BIND log on control port %d:\n%s", cfg.RNDC.Port, strings.Join(lines[max(0, len(lines)-45):], "\n"))
		}
	})
	b := openInstance(t, cfg)
	end := time.Now().Add(5 * time.Second)
	for time.Now().Before(end) {
		if _, err := b.ServiceStatus(t.Context()); err == nil {
			return b
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("BIND control channel did not start")
	return nil
}

func waitCatalogPolicyAnswer(t *testing.T, target DNSViewTarget, name string, rrtype uint16, recursive bool, rcode int, ip string) {
	t.Helper()
	query := new(dns.Msg).SetQuestion(name, rrtype)
	query.RecursionDesired = recursive
	client := dns.Client{Timeout: time.Second}
	if target.Source.IsValid() {
		client.Dialer = &net.Dialer{LocalAddr: &net.UDPAddr{IP: target.Source.AsSlice()}, Timeout: time.Second}
	}
	var reply *dns.Msg
	var err error
	end := time.Now().Add(8 * time.Second)
	for time.Now().Before(end) {
		reply, _, err = client.ExchangeContext(t.Context(), query, target.Address.String())
		if err == nil && reply.Rcode == rcode {
			if ip == "" && len(reply.Answer) == 0 {
				return
			}
			if len(reply.Answer) == 1 {
				if answer, ok := reply.Answer[0].(*dns.A); ok && answer.A.String() == ip {
					return
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("DNS %s at %s returned %v, %v, want %s %s", name, target.Address, reply, err, dns.RcodeToString[rcode], ip)
}

func sameCatalogMember(a, b CatalogMember) bool {
	return a.Name == b.Name && a.Owner == b.Owner && a.Source.File == b.Source.File
}
