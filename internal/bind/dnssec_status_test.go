package bind

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestDNSSECPolicyStatus(t *testing.T) {
	const output = `dnssec-policy: signing policy
current time:  Sun Dec 27 01:33:58 2026

key: 12460 (ECDSAP256SHA256), CSK
  published:      yes - since Sun Dec 27 01:33:57 2026
  key signing:    yes - since Sun Dec 27 01:33:57 2026
  zone signing:   no  - scheduled Sun Dec 27 02:33:57 2026
  Next rollover scheduled on Sun Jan  3 01:33:57 2027
  - goal:          omnipresent
  - ds:            rumoured

key: 25695 (RSASHA256), ZSK
  published:      no
  zone signing:   no
`
	status, err := readDNSSECPolicyStatus(output)
	if err != nil || status.Policy != "signing policy" || len(status.Keys) != 2 {
		t.Fatalf("policy status = %+v, %v", status, err)
	}
	first, second := status.Keys[0], status.Keys[1]
	if first.Tag != 12460 || first.algorithmID() != dns.ECDSAP256SHA256 || first.Role != "CSK" ||
		first.Published == nil || !*first.Published || first.KeySigning == nil || !*first.KeySigning ||
		first.ZoneSigning == nil || *first.ZoneSigning || first.DSState != "rumoured" ||
		first.Goal != "omnipresent" || first.Rollover != "scheduled" || first.RolloverAt != "Sun Jan  3 01:33:57 2027" ||
		second.Tag != 25695 || second.Role != "ZSK" || second.KeySigning != nil ||
		second.Published == nil || *second.Published || second.DSState != "" {
		t.Fatalf("observed keys = %+v", status.Keys)
	}
	for _, tt := range []struct {
		response string
		err      error
	}{
		{"Zone does not have dnssec-policy\n", ErrDNSSECNoPolicy},
		{"", ErrStatusOutput},
		{output + "\nStatus output is truncated...\n", ErrStatusOutput},
		{strings.Replace(output, "12460", "65536", 1), ErrStatusOutput},
		{strings.Replace(output, "published:      yes", "published:      unknown", 1), ErrStatusOutput},
	} {
		if got, err := readDNSSECPolicyStatus(tt.response); !errors.Is(err, tt.err) || got.Policy != "" || len(got.Keys) != 0 {
			t.Errorf("invalid policy response yielded %+v, %v, want %v", got, err, tt.err)
		}
	}
}

func TestDNSSECSigningStatus(t *testing.T) {
	const output = `Signing with key 12460/ECDSAP256SHA256
Done signing with key 25695/RSASHA256
Removing signatures for key 5210/ECDSAP256SHA256
Removing NSEC3 chain 1 0 0 - / creating NSEC chain`
	records, err := readDNSSECSigningStatus(output)
	if err != nil || len(records) != 4 ||
		records[0] != (DNSSECSigningRecord{"Signing with", "12460/ECDSAP256SHA256"}) ||
		records[2] != (DNSSECSigningRecord{"Removing signatures for", "5210/ECDSAP256SHA256"}) ||
		records[3] != (DNSSECSigningRecord{"Removing", "NSEC3 chain 1 0 0 - / creating NSEC chain"}) {
		t.Fatalf("signing status = %+v, %v", records, err)
	}
	if records, err = readDNSSECSigningStatus("No signing records found\n"); err != nil || len(records) != 0 {
		t.Errorf("empty signing status = %+v, %v", records, err)
	}
	if records, err = readDNSSECSigningStatus(output + "\nunknown command"); !errors.Is(err, ErrStatusOutput) || len(records) != 0 {
		t.Errorf("invalid signing output was accepted: %+v, %v", records, err)
	}
}

func TestDNSSECDeriveDS(t *testing.T) {
	const publicKey = "N+cHFelgTic2jKATDygGDojID/qWxPpf+ZEIyjnxpuBhPqVfQMAC5ottGep14WrvS8UOXQqrSUfTbFXr20M6EQ=="
	const expectedDigest = "8C33DE893BF4F4EC0A680FD69F7B4806F56837B04A0D75FBDE4942464D49B7DB"
	key := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: "DNSSEC.Test.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 600},
		Flags: dns.ZONE | dns.SEP, Protocol: 3, Algorithm: dns.ECDSAP256SHA256, PublicKey: publicKey,
	}
	zsk, revoked, otherProtocol := *key, *key, *key
	zsk.Flags = dns.ZONE
	revoked.Flags |= dns.REVOKE
	otherProtocol.Protocol = 0
	keys := []dns.RR{&zsk, &revoked, &otherProtocol}
	if records, err := deriveDS(keys); !errors.Is(err, ErrDNSSECNoDSKeys) || len(records) != 0 {
		t.Fatalf("no eligible keys exported: %+v, %v", records, err)
	}
	records, err := deriveDS(append(keys, key, key))
	if err != nil || len(records) != 1 {
		t.Fatalf("DS export = %+v, %v", records, err)
	}
	ds := records[0]
	// This digest was independently generated with BIND's dnssec-dsfromkey -2.
	if ds.Hdr.Name != "dnssec.test." || ds.KeyTag != 12460 || ds.Algorithm != dns.ECDSAP256SHA256 ||
		ds.DigestType != dns.SHA256 || !strings.EqualFold(ds.Digest, expectedDigest) {
		t.Errorf("unexpected DS export: %+v", ds)
	}
}

func TestDNSSECExportMatchesAllPublishedDelegationKeys(t *testing.T) {
	observed := []DNSSECKeyState{
		{Tag: 4000, Algorithm: "ECDSAP256SHA256", Role: "ZSK", Published: new(true)},
		{Tag: 4001, Algorithm: "ECDSAP256SHA256", Role: "KSK", Published: new(true)},
		{Tag: 4002, Algorithm: "ED25519", Role: "KSK", Published: new(true)},
		{Tag: 4003, Algorithm: "ECDSAP256SHA256", Role: "KSK", Published: new(false)},
	}
	known := dns.DS{KeyTag: 4001, Algorithm: dns.ECDSAP256SHA256}
	if !matchesPublishedDelegationKeys(observed, []dns.DS{known, {KeyTag: 4002, Algorithm: dns.ED25519}}) {
		t.Fatal("two published delegation keys were rejected")
	}
	for _, record := range []dns.DS{
		{KeyTag: 6001, Algorithm: dns.ECDSAP256SHA256}, // A delegation key in a different view using the shared ZSK.
		{KeyTag: 4001, Algorithm: dns.ED25519},         // Key tags are scoped to their algorithm.
		{KeyTag: 4003, Algorithm: dns.ECDSAP256SHA256}, // BIND has not published the key.
	} {
		if matchesPublishedDelegationKeys(observed, []dns.DS{known, record}) {
			t.Errorf("export accepted an unconfirmed delegation key %d/%d", record.KeyTag, record.Algorithm)
		}
	}
}
