package bind

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func changeRRset(owner string, typ uint16, ttl uint32, data ...string) RRsetChange {
	return RRsetChange{RRsetKey: RRsetKey{Owner: owner, Type: typ}, TTL: ttl, RData: data}
}

func TestMasterFileRRsetEditsPreserveText(t *testing.T) {
	cfg := testConfig(t)
	main := filepath.Join(cfg.ManagedZonesDir, "main")
	include := filepath.Join(cfg.ManagedZonesDir, "include")
	b := openInstance(t, cfg)
	text := strings.ReplaceAll(masterApex+`$INCLUDE "../managed/include" ; untouched include
$ORIGIN branch
$TTL 300
$GENERATE 1-2 test-$ A 192.0.2.$ ; untouched generate
set 5m IN A 192.0.2.2  ; unchanged set member
welcome 5m TXT ( "first" ; comment inside a record
      "second" ) ; comment after a record
gone A 192.0.2.99	; comment from a removed record
keep AAAA 2001:db8::1 ; no newline`, "\n", "\r\n")
	child := "$ORIGIN branch\nset 5m IN A 192.0.2.3\t; included member\n"
	writeFile(t, main, text)
	writeFile(t, include, child)

	m := testMaster(t, b, cfg.WorkDir, "", main)
	edits, err := b.ProposeRRsetEdits(t.Context(), m,
		changeRRset("SeT.BRANCH", dns.TypeA, 300, "192.0.2.32", "192.0.2.2", "192.0.2.33"),
		changeRRset("welcome.branch", dns.TypeTXT, 450, `"new (value); safe" "second"`),
		changeRRset("gone.branch", dns.TypeA, 0),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(edits) != 2 || edits[0].Path != main || edits[1].Path != include {
		t.Fatalf("edits = %+v", edits)
	}

	wantMain := strings.Replace(text, `welcome 5m TXT ( "first"`, `welcome 450 TXT ( "new (value); safe" "second"`, 1)
	wantMain = strings.Replace(wantMain, `      "second" )`, "       )", 1)
	wantMain = strings.Replace(wantMain, "gone A 192.0.2.99", "", 1)
	wantMain += "\r\nset.branch.example.test.\t300\tIN\tA\t192.0.2.33\r\n"
	wantChild := strings.Replace(child, "192.0.2.3", "192.0.2.32", 1)
	for i, want := range []struct{ before, after string }{{text, wantMain}, {child, wantChild}} {
		edit := edits[i]
		if string(edit.Before) != want.before || string(edit.After) != want.after {
			t.Fatalf("edit %s = %q, want %q", edit.Path, edit.After, want.after)
		}
		actual, err := os.ReadFile(edit.Path)
		if err != nil || string(actual) != want.before {
			t.Fatalf("proposal changed %s on disk: %q, %v", edit.Path, actual, err)
		}
	}
	edits[0].Before[0] = '%'
	if string(m.SourceFiles()[0].Text) != text {
		t.Fatal("proposal exposes mutable base revision")
	}
}

func TestMasterFileRRsetEditValidation(t *testing.T) {
	cfg := testConfig(t)
	main := filepath.Join(cfg.ManagedZonesDir, "main")
	writeFile(t, main, masterApex+"owner A 192.0.2.2\nowner A 192.0.2.3 ; keep member\n")
	b := openInstance(t, cfg)
	m := testMaster(t, b, cfg.WorkDir, "", main)
	tests := []struct {
		name    string
		changes []RRsetChange
		want    error
	}{
		{"CNAME conflict", []RRsetChange{changeRRset("owner", dns.TypeCNAME, 300, "outside.example.")}, ErrRRsetCNAME},
		{"remove SOA", []RRsetChange{changeRRset("@", dns.TypeSOA, 0)}, ErrApexSOA},
		{"remove NS", []RRsetChange{changeRRset("@", dns.TypeNS, 0)}, ErrApexNS},
		{"outside", []RRsetChange{changeRRset("outside.example.", dns.TypeA, 300, "192.0.2.2")}, ErrZoneMembership},
		{"command syntax as RDATA", []RRsetChange{changeRRset("owner", dns.TypeA, 300, "192.0.2.2\n$INCLUDE secret")}, ErrMasterSyntax},
		{"missing RDATA", []RRsetChange{changeRRset("owner", dns.TypeTXT, 300, " ; TXT data missing")}, ErrMasterSyntax},
		{"same set twice", []RRsetChange{
			changeRRset("owner", dns.TypeA, 300, "192.0.2.2"),
			changeRRset("OWNER.Example.Test.", dns.TypeA, 300, "192.0.2.3"),
		}, ErrRRsetChange},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			edits, err := b.ProposeRRsetEdits(t.Context(), m, tc.changes...)
			if edits != nil || !errors.Is(err, tc.want) {
				t.Fatalf("proposal = %+v, %v, want %v", edits, err, tc.want)
			}
		})
	}

	edits, err := b.ProposeRRsetEdits(t.Context(), m, changeRRset("owner", dns.TypeA, 300, "192.0.2.3"))
	if err != nil || len(edits) != 1 || string(edits[0].After) != masterApex+"owner A 192.0.2.3 ; keep member\n" {
		t.Fatalf("keep second member = %+v, %v", edits, err)
	}
	edits, err = b.ProposeRRsetEdits(t.Context(), m,
		changeRRset("owner", dns.TypeCNAME, 450, "outside.example."),
		changeRRset("owner", dns.TypeA, 0),
		changeRRset("owner-2", 65401, 450, `\# 2 ABFF`),
	)
	if err != nil || len(edits) != 1 || !strings.Contains(string(edits[0].After), "\t450\tIN\tCNAME\toutside.example.") ||
		!strings.Contains(strings.ToUpper(string(edits[0].After)), `TYPE65401	\# 2 ABFF`) {
		t.Fatalf("valid multi-set edit = %+v, %v", edits, err)
	}
}

func TestMasterFileSourceModeForAmbiguousEdits(t *testing.T) {
	tests := []struct {
		name, text string
		change     RRsetChange
		file       string
		line       int
	}{
		{"generated", masterApex + "$GENERATE 1-2 host-$ A 192.0.2.$\n",
			changeRRset("host-1", dns.TypeA, 300, "192.0.2.80"), "main", 5},
		{"repeated include", masterApex + "$INCLUDE ../managed/shared one\n$INCLUDE alias two\n",
			changeRRset("included.one", dns.TypeA, 300, "192.0.2.80"), "shared", 1},
		{"inherited owner", masterApex + "explicit A 192.0.2.3\n    TXT \"inherits explicit\"\n",
			changeRRset("explicit", dns.TypeA, 0), "main", 6},
		{"inherited TTL", "@ 600 SOA ns hostmaster 1 1h 15m 1w 5m\n@ NS ns\nns 600 A 192.0.2.1\n" +
			"existing 301 A 192.0.2.3\nnext A 192.0.2.5\n",
			changeRRset("existing", dns.TypeA, 302, "192.0.2.3"), "main", 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			main := filepath.Join(cfg.ManagedZonesDir, "main")
			shared := filepath.Join(cfg.ManagedZonesDir, "shared")
			writeFile(t, main, tc.text)
			writeFile(t, shared, "included A 192.0.2.3\n")
			link(t, shared, filepath.Join(cfg.WorkDir, "alias"))
			b := openInstance(t, cfg)
			m := testMaster(t, b, cfg.WorkDir, "", main)
			edits, err := b.ProposeRRsetEdits(t.Context(), m, tc.change)
			var source *SourceModeError
			if edits != nil || !errors.Is(err, ErrSourceModeRequired) || !errors.As(err, &source) ||
				source.Source.File != filepath.Join(cfg.ManagedZonesDir, tc.file) || source.Source.Line != tc.line {
				t.Fatalf("ambiguous edit = %+v, %v", edits, err)
			}
			for _, file := range m.SourceFiles() {
				if file.Path == source.Source.File {
					if source.Source.Offset >= len(file.Text) || len(file.Text) == 0 {
						t.Fatalf("source position = %+v, file has %d bytes", source.Source, len(file.Text))
					}
					return
				}
			}
			t.Fatal("original source for fallback was not found")
		})
	}
}

func TestMasterFileRRsetEditWriteGrants(t *testing.T) {
	cfg := testConfig(t)
	main := filepath.Join(cfg.ManagedZonesDir, "main")
	readOnly := filepath.Join(cfg.WorkDir, "include")
	writeFile(t, main, masterApex+"$INCLUDE include\n")
	writeFile(t, readOnly, "child A 192.0.2.3\n")
	b := openInstance(t, cfg)
	m := testMaster(t, b, cfg.WorkDir, "", main)
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	edits, err := b.ProposeRRsetEdits(t.Context(), m, changeRRset("child", dns.TypeA, 300, "192.0.2.4"))
	var diagnostic *MasterFileError
	if edits != nil || !errors.Is(err, ErrOutsideRoots) || !errors.As(err, &diagnostic) || diagnostic.Source.File != readOnly {
		t.Fatalf("readonly edit = %+v, %v", edits, err)
	}
	edits, err = b.ProposeRRsetEdits(t.Context(), m, changeRRset("child", dns.TypeA, 300, "192.0.2.3"))
	if err != nil || len(edits) != 0 {
		t.Fatalf("unchanged readonly set = %+v, %v", edits, err)
	}
}
