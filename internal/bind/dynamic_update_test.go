package bind

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

func TestDNSUpdateKeyConfiguration(t *testing.T) {
	load := func(input string) (Config, error) {
		return ConfigFromEnv(func(name string) string {
			if name == "BIND_DNS_UPDATE_KEYS" {
				return input
			}
			return ""
		})
	}
	cfg, err := load(`[{"zone":"EXAMPLE.test","key":"Example-Admin"}]`)
	want := DNSUpdateKey{View: DefaultView, Class: "IN", Zone: "example.test.", Key: "example-admin."}
	if err != nil || len(cfg.DNSUpdateKeys) != 1 || cfg.DNSUpdateKeys[0] != want {
		t.Fatalf("DNS UPDATE key scope = %v, %v", cfg.DNSUpdateKeys, err)
	}
	for _, input := range []string{
		`[{"view":"internal","zone":"example.test","key":"access"},{"view":"internal","zone":"example.test","key":"other"}]`,
		`[{"view":"internal","zone":"example.test","key":"access"},{"view":"public","zone":"example.test","key":"ACCESS."}]`,
		`[{"class":"ANY","zone":"example.test","key":"access"}]`,
		`[{"zone":"example.test"}]`,
	} {
		if _, err := load(input); !errors.Is(err, errDNSUpdateKeys) {
			t.Fatalf("invalid DNS UPDATE key scope accepted: %s (%v)", input, err)
		}
	}
}

func TestDynamicMessageGuardsPresentAndAbsentRRsets(t *testing.T) {
	parse := func(text string) dns.RR {
		t.Helper()
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		return rr
	}
	id := ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	old := parse("old.example.test. 720 IN A 192.0.2.10")
	second := parse("old.example.test. 720 IN A 192.0.2.20")
	added := parse("new.example.test. 360 IN TXT \"new\"")
	soa := parse("example.test. 300 IN SOA ns.example.test. hostmaster.example.test. 1 3600 900 604800 300").(*dns.SOA)
	update := dynamicUpdate{id: id, edits: []dynamicRRsetEdit{
		{key: rrsetKey(old), before: []dns.RR{old, second}},
		{key: rrsetKey(added), after: []dns.RR{added}},
	}}
	msg := update.message(dns.ClassINET, soa)
	if len(msg.Answer) != 4 || len(msg.Ns) != 2 || msg.Question[0] != (dns.Question{Name: id.Name, Qtype: dns.TypeSOA, Qclass: dns.ClassINET}) {
		t.Fatalf("invalid update sections: %v", msg)
	}
	for i, want := range []dns.RR{soa, old, second} {
		if rr := msg.Answer[i]; !dns.IsDuplicate(rr, want) || rr.Header().Ttl != 0 {
			t.Fatalf("invalid value-dependent prerequisite: %v", rr)
		}
	}
	absent, ok := msg.Answer[3].(*dns.ANY)
	if !ok || absent.Hdr.Rrtype != dns.TypeTXT || absent.Hdr.Class != dns.ClassNONE || absent.Hdr.Name != added.Header().Name {
		t.Fatalf("invalid absence prerequisite: %v", msg.Answer[3])
	}
	if old.Header().Ttl != 720 || second.Header().Ttl != 720 || soa.Hdr.Ttl != 300 {
		t.Fatal("wire construction altered the draft snapshot")
	}
}
