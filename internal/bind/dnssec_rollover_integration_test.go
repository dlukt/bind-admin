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
	"time"

	"github.com/miekg/dns"
)

func TestIsolatedBindDNSSECParentRollover(t *testing.T) {
	fixture := isolatedBindConfig(t)
	rndcKey, err := os.ReadFile(filepath.Join(fixture.WorkDir, "rndc.key"))
	if err != nil {
		t.Fatal(err)
	}
	parentCfg := catalogIntegrationConfig(t, fixture.Tools, 19549, rndcKey)
	childCfg := catalogIntegrationConfig(t, fixture.Tools, 19550, rndcKey)
	const parentName = "parent.test."
	const policy = "short-rollover"
	parentID := ZoneID{Class: "IN", Name: parentName}
	id := ZoneID{View: "private child", Class: "IN", Name: "child.parent.test."}
	parentTarget := DNSViewTarget{Address: netip.MustParseAddrPort("127.0.0.1:15490")}
	childTarget := DNSViewTarget{
		View: id.View, Class: id.Class, Address: netip.MustParseAddrPort("127.0.0.1:15491"),
		Source: netip.MustParseAddr("127.0.0.2"),
	}
	childCfg.DNSTargets = []DNSViewTarget{childTarget}

	const parentMaster = `$TTL 5
@ SOA ns hostmaster %d 60 60 600 5
@ NS ns
ns A 192.0.2.53
child NS ns.child
ns.child A 192.0.2.54
`
	parentPath := filepath.Join(parentCfg.WorkDir, "parent.db")
	writeFile(t, parentPath, fmt.Sprintf(parentMaster, 1))
	parent := startCatalogIntegrationNamed(t, parentCfg, `
options {
  directory ".";
  listen-on port 15490 { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  notify no;
  session-keyfile none;
};
zone "parent.test" { type primary; file "parent.db"; };
`)

	const childMaster = `$TTL 5
@ SOA ns hostmaster 1 60 60 600 5
@ NS ns
ns A 192.0.2.54
www A 192.0.2.57 ; unsigned source
`
	childPath := filepath.Join(childCfg.WorkDir, "child.db")
	writeFile(t, childPath, childMaster)
	// Short fixture timers allow BIND to perform every transition on its own clock.
	child := startCatalogIntegrationNamed(t, childCfg, `
options {
  directory ".";
  listen-on port 15491 { 127.0.0.1; };
  listen-on-v6 { none; };
  recursion no;
  dnssec-validation no;
  notify no;
  session-keyfile none;
};
dnssec-policy "short-rollover" {
  dnskey-ttl 1;
  max-zone-ttl 5;
  parent-ds-ttl 5;
  parent-propagation-delay 1;
  publish-safety 0;
  retire-safety 0;
  zone-propagation-delay 1;
  keys {
    ksk lifetime unlimited algorithm ecdsap256sha256;
    zsk lifetime unlimited algorithm ecdsap256sha256;
  };
};
view "private child" {
  match-clients { 127.0.0.2; };
  zone "child.parent.test" {
    type primary;
    file "child.db";
    dnssec-policy "short-rollover";
    checkds no;
  };
};
`)
	configBefore, err := os.ReadFile(childCfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := child.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	zone := requireZone(t, inventory, id)
	assertInlineSignedAddress(t, childTarget, id.Name, "192.0.2.57")

	parentSerial := 1
	publishParent := func(records ...dns.DS) {
		t.Helper()
		var master strings.Builder
		parentSerial++
		fmt.Fprintf(&master, parentMaster, parentSerial)
		for _, record := range records {
			record.Hdr.Ttl = 5
			fmt.Fprintln(&master, &record)
		}
		writeFile(t, parentPath, master.String())
		if _, err := parent.runRNDC(t.Context(), "reload", parentName); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			answer, err := authoritativeApex(t.Context(), parentTarget, id, dns.ClassINET, dns.TypeDS)
			if err != nil || !parentServesDS(answer, records) {
				continue
			}
			soa, err := authoritativeApex(t.Context(), parentTarget, parentID, dns.ClassINET, dns.TypeSOA)
			if err == nil && len(soa) == 1 && soa[0].(*dns.SOA).Serial == uint32(parentSerial) {
				t.Logf("parent serves SOA serial %d and DS RRset %v", parentSerial, answer)
				return
			}
		}
		t.Fatalf("parent did not serve the expected DS RRset after reload at SOA revision %d", parentSerial)
	}
	control := func(action DNSSECOperation, key DNSSECKeyState) {
		t.Helper()
		if got, err := child.ControlDNSSEC(t.Context(), id, zone.Type, policy, action, key.ID()); err != nil || got != id {
			t.Fatalf("%s for %s on %v: got %v, %v", action, key.ID(), id, got, err)
		}
		t.Logf("BIND acknowledged %s for %s", action, key.ID())
	}
	export := func(key DNSSECKeyState) dns.DS {
		t.Helper()
		records, err := child.ExportDS(t.Context(), inventory, zone)
		index := slices.IndexFunc(records, func(ds dns.DS) bool {
			return ds.KeyTag == key.Tag && ds.Algorithm == key.ID().Algorithm
		})
		if err != nil || index < 0 {
			t.Fatalf("child did not export DS for %s: %v, %v", key.ID(), records, err)
		}
		return records[index]
	}

	initial := waitRolloverKey(t, child, zone, "initial DS awaiting publication", func(key DNSSECKeyState) bool {
		return key.Role == "KSK" && key.Goal == "omnipresent" && key.DSState == "rumoured"
	})
	initialDS := export(initial)
	publishParent(initialDS)
	control(DNSSECDSPublished, initial)
	initial = waitRolloverKey(t, child, zone, "initial DS omnipresent", func(key DNSSECKeyState) bool {
		return key.ID() == initial.ID() && key.DSState == "omnipresent"
	})
	if _, err := child.ControlDNSSEC(t.Context(), id, zone.Type, policy, DNSSECDSPublished, initial.ID()); !errors.Is(err, ErrDNSSECOperationChanged) {
		t.Fatalf("publication of an already omnipresent DS was not rejected: %v", err)
	}
	if _, err := child.ControlDNSSEC(t.Context(), id, zone.Type, policy, DNSSECDSWithdrawn, initial.ID()); !errors.Is(err, ErrDNSSECOperationChanged) {
		t.Fatalf("withdrawal of the active KSK was not rejected: %v", err)
	}

	control(DNSSECRollover, initial)
	replacement := waitRolloverKey(t, child, zone, "replacement DS awaiting publication", func(key DNSSECKeyState) bool {
		return key.Role == "KSK" && key.ID() != initial.ID() && key.Goal == "omnipresent" && key.DSState == "rumoured"
	})
	replacementDS := export(replacement)
	publishParent(initialDS, replacementDS)
	control(DNSSECDSPublished, replacement)
	waitRolloverKey(t, child, zone, "replacement DS omnipresent", func(key DNSSECKeyState) bool {
		return key.ID() == replacement.ID() && key.DSState == "omnipresent"
	})
	retiring := waitRolloverKey(t, child, zone, "previous DS awaiting withdrawal", func(key DNSSECKeyState) bool {
		return key.ID() == initial.ID() && key.Goal == "hidden" && key.DSState == "unretentive"
	})

	publishParent(replacementDS)
	control(DNSSECDSWithdrawn, retiring)
	confirmedAt := time.Now()
	waitRolloverKey(t, child, zone, "previous DS remains unretentive after confirmation", func(key DNSSECKeyState) bool {
		return key.ID() == retiring.ID() && key.DSState == "unretentive"
	})
	waitRolloverKey(t, child, zone, "previous DS is hidden and the KSK is unpublished", func(key DNSSECKeyState) bool {
		return key.ID() == retiring.ID() && key.DSState == "hidden" && key.Published != nil && !*key.Published
	})
	t.Logf("previous DS became hidden %s after confirmation", time.Since(confirmedAt).Round(time.Millisecond))
	if _, err := child.ControlDNSSEC(t.Context(), id, zone.Type, policy, DNSSECDSWithdrawn, retiring.ID()); !errors.Is(err, ErrDNSSECOperationChanged) {
		t.Fatalf("withdrawal of an already hidden DS was not rejected: %v", err)
	}
	records, err := child.ExportDS(t.Context(), inventory, zone)
	if err != nil || len(records) != 1 || compareDS(records[0], replacementDS) != 0 {
		t.Fatalf("the child still publishes an unexpected delegation key: %v, %v", records, err)
	}
	assertInlineSignedAddress(t, childTarget, id.Name, "192.0.2.57")
	assertFileText(t, childCfg.MainConfig, string(configBefore))
	assertFileText(t, childPath, childMaster)
	t.Log("only the replacement delegation key is served and the child still answers with signed records")
}

func waitRolloverKey(t *testing.T, child *Instance, zone Zone, phase string, match func(DNSSECKeyState) bool) DNSSECKeyState {
	t.Helper()
	var status DNSSECPolicyStatus
	var err error
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		status, err = child.DNSSECKeyStatus(t.Context(), zone)
		if err != nil {
			continue
		}
		if index := slices.IndexFunc(status.Keys, match); index >= 0 {
			key := status.Keys[index]
			t.Logf("%s: key %s goal=%s ds=%s", phase, key.ID(), key.Goal, key.DSState)
			return key
		}
	}
	t.Fatalf("waiting for %s: %+v, %v", phase, status, err)
	return DNSSECKeyState{}
}

func parentServesDS(answer []dns.RR, expected []dns.DS) bool {
	if len(answer) != len(expected) {
		return false
	}
	for _, record := range expected {
		if !slices.ContainsFunc(answer, func(rr dns.RR) bool {
			ds := rr.(*dns.DS)
			return ds.KeyTag == record.KeyTag && ds.Algorithm == record.Algorithm &&
				ds.DigestType == record.DigestType && strings.EqualFold(ds.Digest, record.Digest)
		}) {
			return false
		}
	}
	return true
}
