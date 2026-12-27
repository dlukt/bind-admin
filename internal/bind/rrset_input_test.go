package bind

import (
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func typedRRsetSamples() map[string][]string {
	return map[string][]string{
		"SOA":   {"ns1", "hostmaster", "4294967295", "3600", "300", "604800", "300"},
		"NS":    {"ns1"},
		"A":     {"192.0.2.9"},
		"AAAA":  {"2001:0db8::1"},
		"CNAME": {"service"},
		"MX":    {"10", "mail"},
		"TXT":   {`"two strings" "incl. \\\"quotes\"; () and \001 escapes"`},
		"PTR":   {"host.example.net."},
		"SRV":   {"10", "20", "8443", "service"},
		"CAA":   {"128", "issue", "letsencrypt.org; text (with a quote \")"},
		"TLSA":  {"3", "1", "1", strings.Repeat("B4", 32)},
		"DS":    {"12345", "13", "2", strings.Repeat("CD", 32)},
		"SVCB":  {"1", "service", `alpn="h2,h3" port=8443`},
		"HTTPS": {"0", "proxy", ""},
	}
}

func TestTypedRRsetInputRoundTrip(t *testing.T) {
	samples := typedRRsetSamples()
	const apex = "example.test."
	for _, input := range RRsetInputs {
		t.Run(input.Type, func(t *testing.T) {
			format := func(values []string) dns.RR {
				t.Helper()
				data, err := input.RData(apex, values)
				if err != nil {
					t.Fatal(err)
				}
				key, err := NewRRsetKey(ZoneID{Name: apex}, "@", input.Type, "")
				if err != nil {
					t.Fatal(err)
				}
				record, err := parseReplacementRecord(apex, dns.ClassINET, key, 300, data)
				if err != nil {
					t.Fatalf("parse %q: %v", data, err)
				}
				return record
			}
			first := format(samples[input.Type])
			roundTrip := format(input.Values(rrPresentationData(first)))
			if !dns.IsDuplicate(first, roundTrip) {
				t.Fatalf("typed input changed round-tripped record: %s to %s", first, roundTrip)
			}
		})
	}
}

func TestTypedRRsetInputRejectsInvalidFields(t *testing.T) {
	for _, tc := range []struct {
		typ, field string
		values     []string
	}{
		{"A", "ipv4", []string{"2001:db8::1"}},
		{"AAAA", "ipv6", []string{"fe80::1%lo"}},
		{"MX", "preference", []string{"65536", "mx"}},
		{"SOA", "refresh", []string{"ns", "hostmaster", "1", "-1", "300", "604800", "30"}},
		{"SRV", "target", []string{"0", "0", "443", "target ; comment"}},
		{"CAA", "tag", []string{"0", `bad"tag`, "value"}},
		{"TLSA", "certificate", []string{"3", "1", "1", "4"}},
		{"DS", "algorithm", []string{"123", "300", "2", "ab"}},
		{"TXT", "text", []string{`"chunk"; line comment`}},
		{"HTTPS", "parameters", []string{"1", "service", "alpn=h2\nextra A 192.0.2.99"}},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			form, _ := TypedRRsetInput(tc.typ)
			_, err := form.RData("example.test.", tc.values)
			var field *RRsetFieldError
			if !errors.As(err, &field) || field.Field != tc.field {
				t.Fatalf("typed input returned %v, want invalid field %s", err, tc.field)
			}
		})
	}
}
