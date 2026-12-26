package bind

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const masterApex = "$TTL 5m\n@ SOA ns hostmaster 1 1h 15m 1w 5m\n@ NS ns\nns A 192.0.2.1\n"

func testMaster(t *testing.T, b *Instance, workdir, class, path string) *MasterFile {
	t.Helper()
	master, err := b.ReadMasterFile(t.Context(), workdir, ZoneID{Class: class, Name: "Example.Test"}, path)
	if err != nil {
		t.Fatal(err)
	}
	return master
}

func masterSet(t *testing.T, master *MasterFile, owner string, typ uint16) RRset {
	t.Helper()
	for _, set := range master.RRsets() {
		if set.Owner == owner && set.Type == typ {
			return set
		}
	}
	t.Fatalf("no %s RRset at %s", dns.Type(typ), owner)
	return RRset{}
}

func TestMasterFileReadsInBINDContext(t *testing.T) {
	cfg := testConfig(t)
	runtimeDir := makeDir(t, cfg.WorkDir, "run")
	main := filepath.Join(cfg.ManagedZonesDir, "main.db")
	child := filepath.Join(cfg.ManagedZonesDir, "sub.db")
	nested := filepath.Join(cfg.ManagedZonesDir, "leaves.db")
	writeFile(t, cfg.MainConfig, "options { directory \"run\"; }; zone \"example.test\" { type primary; file \""+main+"\"; };")
	link(t, child, filepath.Join(runtimeDir, "child zone"))
	writeFile(t, child, "mail A 192.0.2.8\n$TTL 2h\n$INCLUDE \""+nested+"\" leaf\n")
	writeFile(t, nested, "alias CNAME mail.branch.example.test.\n")
	text := masterApex + `keep A 192.0.2.2
$INCLUDE "child zone" branch ; parent include
    TXT "resumed ; (owner)" "escaped \"quotes\""
$ORIGIN branch
$GENERATE 1-3/2 node-${0,2,d} A 192.0.2.$
$GENERATE 1024-1025 ${0,3,n} AAAA 2001:db8::${0,4,x}
$GENERATE 1-2 mx-$ MX "10 mail"
$GENERATE 1-2 text-$ TXT "\"\$-$-$$\""
x\046y TYPE65401 \# 2 AA55
`
	writeFile(t, main, text)

	b := openInstance(t, cfg)
	inv, err := b.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	zone := inv.Zones[0]
	master, err := b.ReadMasterFile(t.Context(), "", zone.ID, zone.MasterFile.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err := master.Validate(); err != nil {
		t.Fatal(err)
	}
	if master.Zone() != zone.ID || master.Path() != main || inv.WorkingDirectory != runtimeDir {
		t.Fatalf("unexpected zone attributes: %+v, %q, %q", master.Zone(), master.Path(), inv.WorkingDirectory)
	}
	includes := master.Includes()
	if len(includes) != 2 || includes[0].Target != child || includes[0].Source.Line != 6 ||
		includes[1].Target != nested || includes[1].Parent != 1 {
		t.Fatalf("include occurrences = %+v", includes)
	}
	files := master.SourceFiles()
	if len(files) != 3 || files[0].Path != main || string(files[0].Text) != text || files[2].Path != nested {
		t.Fatalf("source snapshots = %+v", files)
	}
	files[0].Text[0] = '%'
	if string(master.SourceFiles()[0].Text) != text {
		t.Fatal("snapshot exposes mutable source storage")
	}

	kept := masterSet(t, master, "keep.example.test.", dns.TypeTXT).Records[0]
	if kept.RR.Header().Ttl != 7200 || kept.Source.Line != 7 || kept.Source.Column != 5 ||
		!reflect.DeepEqual(kept.RR.(*dns.TXT).Txt, []string{"resumed ; (owner)", `escaped \"quotes\"`}) {
		t.Fatalf("restored owner/RDATA = %+v", kept)
	}
	nibble := masterSet(t, master, "0.0.4.branch.example.test.", dns.TypeAAAA).Records[0]
	if !nibble.Generated || nibble.Source.Line != 10 || nibble.RR.Header().Ttl != 7200 {
		t.Fatalf("generated record = %+v", nibble)
	}
	if got := masterSet(t, master, "node-03.branch.example.test.", dns.TypeA).Records[0].RR.(*dns.A).A.String(); got != "192.0.2.3" {
		t.Fatalf("generated address = %s", got)
	}
	if got := masterSet(t, master, "mx-2.branch.example.test.", dns.TypeMX).Records[0].RR.(*dns.MX).Mx; got != "mail.branch.example.test." {
		t.Fatalf("generated MX target = %q", got)
	}
	if got := masterSet(t, master, "text-1.branch.example.test.", dns.TypeTXT).Records[0].RR.(*dns.TXT).Txt; !reflect.DeepEqual(got, []string{"$-1-$"}) {
		t.Fatalf("generated TXT = %q", got)
	}
	if got := masterSet(t, master, `x\.y.branch.example.test.`, 65401).Records[0].RR.(*dns.RFC3597).Rdata; !strings.EqualFold(got, "aa55") {
		t.Fatalf("unknown type RDATA = %q", got)
	}
}

func TestMasterFileChecksRRsets(t *testing.T) {
	tests := []struct {
		name, text string
		rule       error
	}{
		{"uniform TTL", masterApex + "X 10 A 192.0.2.2\nx 20 A 192.0.2.3\n", ErrRRsetTTL},
		{"generated TTL", masterApex + "$GENERATE 1-2 x-$ 10 A 192.0.2.$\nx-1 20 A 192.0.2.3\n", ErrRRsetTTL},
		{"CNAME and other data", masterApex + "x CNAME target\nX TXT \"same owner\"\n", ErrRRsetCNAME},
		{"CNAME different targets", masterApex + "x CNAME target\nX CNAME other\n", ErrRRsetCNAME},
		{"CNAME with DNSSEC", masterApex + "x CNAME target\nX CNAME TARGET\nx NSEC next CNAME NSEC\n", nil},
		{"CNAME at apex", masterApex + "@ CNAME target\n", ErrRRsetCNAME},
		{"missing apex SOA", "$TTL 5m\n@ NS ns\n", ErrApexSOA},
		{"multiple SOA", masterApex + "@ SOA ns hostmaster 2 1h 15m 1w 5m\n", ErrApexSOA},
		{"identical SOA", masterApex + "@ SOA NS HOSTMASTER 1 1h 15m 1w 5m\n", nil},
		{"SOA below apex", masterApex + "x SOA ns hostmaster 2 1h 15m 1w 5m\n", ErrApexSOA},
		{"missing apex NS", strings.Replace(masterApex, "@ NS ns", "child NS ns", 1), ErrApexNS},
		{"out of zone", masterApex + "notexample.test. A 192.0.2.2\n", ErrZoneMembership},
		{"escaped label boundary", masterApex + "x\\046example.test. A 192.0.2.2\n", ErrZoneMembership},
		{"wrong class", masterApex + "x CH TXT \"CHAOS\"\n", ErrZoneClass},
		{"valid external RDATA target", masterApex + "x MX 1 mx.outside.test.\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			path := filepath.Join(cfg.ManagedZonesDir, "zone")
			writeFile(t, path, tc.text)
			m := testMaster(t, openInstance(t, cfg), cfg.WorkDir, "", path)
			err := m.Validate()
			if !errors.Is(err, tc.rule) {
				t.Fatalf("Validate() = %v, want %v", err, tc.rule)
			}
			if err != nil {
				var diagnostic *MasterFileError
				if !errors.As(err, &diagnostic) || diagnostic.Source.File != path || diagnostic.Source.Line < 1 {
					t.Fatalf("unpositioned error: %v", err)
				}
			}
		})
	}
}

func TestMasterFileDNSParserAndLegacyDefaults(t *testing.T) {
	cfg := testConfig(t)
	b := openInstance(t, cfg)
	path := filepath.Join(cfg.ManagedZonesDir, "zone")
	writeFile(t, path, `@ SOA ns hostmaster 1 1h 15m 1w 301
@ NS ns
display 11m TXT "short TTL"
other TXT "SOA default"
`)
	master := testMaster(t, b, cfg.WorkDir, "CH", path)
	if err := master.Validate(); err != nil {
		t.Fatal(err)
	}
	record := masterSet(t, master, "other.example.test.", dns.TypeTXT).Records[0].RR
	if record.Header().Class != dns.ClassCHAOS || record.Header().Ttl != 301 {
		t.Fatalf("legacy defaults = %+v", record.Header())
	}
	for _, line := range []string{
		"x A 999.0.2.1",
		"x A",
		"x TYPE1 \\# 5 C0000201FF",
		"x TLSA 3 1 1 not-hex",
		"x 2147483648 A 192.0.2.2",
		"$TTL 99999999999999999999w",
		"    $TTL 300",
		"\t$INCLUDE child.db",
		"x TXT (\"one\" (\"two\")))",
	} {
		writeFile(t, path, masterApex+line+"\n")
		_, err := b.ReadMasterFile(t.Context(), cfg.WorkDir, ZoneID{Name: "example.test."}, path)
		var diagnostic *MasterFileError
		if !errors.Is(err, ErrMasterSyntax) || !errors.As(err, &diagnostic) ||
			diagnostic.Source.Line != 5 || strings.Contains(err.Error(), "not-hex") {
			t.Fatalf("reading %q = %v", line, err)
		}
	}
}

func TestMasterFileIncludeGrants(t *testing.T) {
	cfg := testConfig(t)
	out := makeDir(t, filepath.Dir(cfg.WorkDir), "outside")
	outside := filepath.Join(out, "secret")
	main := filepath.Join(cfg.ManagedZonesDir, "zone")
	writeFile(t, outside, "private file body")
	link(t, outside, filepath.Join(cfg.WorkDir, "escape"))
	link(t, main, filepath.Join(cfg.WorkDir, "cycle"))
	link(t, out, filepath.Join(cfg.WorkDir, "link"))
	b := openInstance(t, cfg)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{outside, ErrOutsideRoots},
		{"escape", ErrOutsideRoots},
		{"../outside/secret", ErrOutsideRoots},
		{"link/../managed/zone", ErrOutsideRoots},
		{"cycle", ErrMasterCycle},
		{"missing", os.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, main, masterApex+"$INCLUDE \""+tc.name+"\"\n")
			_, err := b.ReadMasterFile(t.Context(), cfg.WorkDir, ZoneID{Name: "example.test."}, main)
			var diagnostic *MasterFileError
			if !errors.Is(err, tc.err) || !errors.As(err, &diagnostic) ||
				diagnostic.Source.File != main || diagnostic.Source.Line != 5 ||
				strings.Contains(err.Error(), "private file body") {
				t.Fatalf("include %q = %v, want %v in %s:5", tc.name, err, tc.err, main)
			}
		})
	}
	_, err := b.ReadMasterFile(t.Context(), cfg.WorkDir, ZoneID{Name: "example.test."}, outside)
	if !errors.Is(err, ErrOutsideRoots) {
		t.Fatalf("outside main file = %v", err)
	}

	writeFile(t, main, masterApex+"$INCLUDE granted/../extra\n")
	writeFile(t, filepath.Join(cfg.ManagedZonesDir, "extra"), "child TXT \"reachable\"\n")
	dir := makeDir(t, cfg.ManagedZonesDir, "nested")
	link(t, dir, filepath.Join(cfg.WorkDir, "granted"))
	master := testMaster(t, b, cfg.WorkDir, "", main)
	if err := master.Validate(); err != nil {
		t.Fatal(err)
	}
	masterSet(t, master, "child.example.test.", dns.TypeTXT)
}
