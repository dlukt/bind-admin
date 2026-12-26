package bind

import (
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestNextSOASerial(t *testing.T) {
	tests := []struct {
		name      string
		bases     []uint32
		want      uint32
		ambiguous bool
	}{
		{name: "same file and live", bases: []uint32{7, 7}, want: 8},
		{name: "file ahead", bases: []uint32{20, 7}, want: 21},
		{name: "live ahead", bases: []uint32{7, 20}, want: 21},
		{name: "wrap", bases: []uint32{math.MaxUint32, math.MaxUint32 - 1}, want: 0},
		{name: "live already wrapped", bases: []uint32{math.MaxUint32, 0}, want: 1},
		{name: "file already wrapped", bases: []uint32{0, math.MaxUint32}, want: 1},
		{name: "largest possible advance", bases: []uint32{0, serialHalfRange - 2}, want: serialHalfRange - 1},
		{name: "successor exactly half away", bases: []uint32{0, serialHalfRange - 1}, ambiguous: true},
		{name: "unordered pair", bases: []uint32{serialHalfRange + 42, 42}, ambiguous: true},
		{name: "cycle across three live and file serials", bases: []uint32{0, serialHalfRange - 2, math.MaxUint32 - 3}, ambiguous: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for range 2 {
				got, err := nextSOASerial(tc.bases)
				if tc.ambiguous && !errors.Is(err, ErrDraftSerialOrder) || !tc.ambiguous && (err != nil || got != tc.want) {
					t.Errorf("nextSOASerial(%v) = %d, %v; want %d, ambiguous %t", tc.bases, got, err, tc.want, tc.ambiguous)
				}
				slices.Reverse(tc.bases)
			}
		})
	}
}

func TestDraftBumpsSOATokenInSharedInclude(t *testing.T) {
	cfg := transactionTestConfig(t)
	cfg.Tools.RNDC = filepath.Join(cfg.WorkDir, "test-rndc")
	writeExecutable(t, cfg.Tools.RNDC, `#!/bin/sh
case "$*" in
'zonestatus example.test. IN internal') serial=4294967294 ;;
'zonestatus example.test. IN public') serial=4294967295 ;;
*) exit 99 ;;
esac
printf '%s\n' 'name: example.test.' 'type: primary' "serial: $serial" 'secure: no'
`)
	writeFile(t, cfg.MainConfig, `view "internal" { zone "example.test" { type primary; file "internal.db"; }; };
view "public" { zone "example.test" { type primary; file "public.db"; }; };
`)
	shared := filepath.Join(cfg.WorkDir, "soa.inc")
	const soa = "@ IN SOA ns hostmaster (\r\n\t4294967293 ; private-serial-comment\r\n\t1h 15m 1w 5m )\r\n"
	writeFile(t, shared, soa)
	const zoneText = "$TTL 5m\n$INCLUDE \"soa.inc\"\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.2\n"
	main := filepath.Join(cfg.WorkDir, "internal.db")
	public := filepath.Join(cfg.WorkDir, "public.db")
	writeFile(t, main, zoneText)
	writeFile(t, public, zoneText)
	b := openInstance(t, cfg)
	id := ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	draft, err := b.ProposeDraft(t.Context(), DraftChange{Zone: id, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.3")}})
	if err != nil {
		t.Fatal(err)
	}
	preview := draft.Preview()
	other := ZoneID{View: "public", Class: "IN", Name: "example.test."}
	assertProposedSerial(t, preview, id, 0)
	assertProposedSerial(t, preview, other, 0)
	if !slices.Equal(preview.Reload, []ZoneID{id, other}) || len(preview.Files) != 2 {
		t.Fatalf("incorrect shared SOA update: %+v", preview)
	}
	assertFileText(t, shared, soa)
	wantSOA := strings.Replace(soa, "4294967293", "0", 1)
	for _, file := range draft.CandidateFiles() {
		if file.Base.Path == shared && file.After != wantSOA {
			t.Fatalf("SOA edit changed other bytes: %q", file.After)
		}
	}
	if strings.Contains(preview.Files[1].Text, "private-serial-comment") {
		t.Fatalf("serial diff exposed a comment: %q", preview.Files[1].Text)
	}
	result, err := b.ApplyDraft(t.Context(), draft)
	if err != nil || result.TransactionID == "" {
		t.Fatalf("apply wrapped serial: %+v, %v", result, err)
	}
	assertFileText(t, shared, wantSOA)
	assertFileText(t, public, zoneText)
}

func TestDraftManagedSerialComposesWithSOAEdit(t *testing.T) {
	cfg, path, _, change := draftSerialFixture(t, "20", "30")
	change.RRsets = append(change.RRsets, changeRRset("@", dns.TypeSOA, 300, "ns other 999 2h 15m 1w 5m"))
	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	assertProposedSerial(t, draft.Preview(), change.Zone, 31)
	candidate := draft.CandidateFiles()[0]
	if candidate.Base.Path != path || !strings.Contains(candidate.After, "other.example.test. 31 7200") ||
		strings.Contains(candidate.After, "999") || !strings.Contains(candidate.After, "www A 192.0.2.20") {
		t.Fatalf("SOA and RRset edits were not composed: %q", candidate.After)
	}
	if diff := draft.Preview().Files[0].Text; !strings.Contains(diff, "other.example.test. 31 7200") {
		t.Fatalf("serial absent from edited SOA diff: %q", diff)
	}
}

func TestDraftPreservesOpaqueSOAEncoding(t *testing.T) {
	cfg, path, _, change := draftSerialFixture(t, "16909060", "")
	soa, err := dns.NewRR("example.test. 300 IN SOA ns.example.test. hostmaster.example.test. 16909060 3600 900 604800 300")
	if err != nil {
		t.Fatal(err)
	}
	var opaque dns.RFC3597
	if err := opaque.ToRFC3597(soa); err != nil {
		t.Fatal(err)
	}
	fields := strings.SplitN(opaque.String(), `\#`, 2)
	rdata := strings.Replace(fields[1], "01020304", "0102 ; wire serial\n 0304", 1)
	original := "$TTL 5m\n" + fields[0] + `( \#` + rdata + " )\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.2\n"
	writeFile(t, path, original)
	b := openInstance(t, cfg)
	draft, err := b.ProposeDraft(t.Context(), change)
	if err != nil {
		t.Fatal(err)
	}
	assertProposedSerial(t, draft.Preview(), change.Zone, 16909061)
	want := strings.Replace(original, "0304", "0305", 1)
	want = strings.Replace(want, "192.0.2.2\n", "192.0.2.20\n", 1)
	if got := draft.CandidateFiles()[0].After; got != want {
		t.Fatalf("candidate = %q, want %q", got, want)
	}
}

func TestDraftRechecksSOASerialBeforeWriting(t *testing.T) {
	for _, tc := range []struct {
		name, disk, live, later string
		before, after           uint32
		whileValidating         bool
		wantErr                 error
	}{
		{name: "live advances before apply", disk: "7", live: "20", later: "30", before: 21, after: 31, wantErr: ErrDraftConflict},
		{name: "loaded value appears", disk: "4294967295", later: "0", after: 1, wantErr: ErrDraftConflict},
		{name: "live advances during validation", disk: "7", live: "20", later: "30", before: 21, after: 31, whileValidating: true, wantErr: ErrDraftConflict},
		{name: "file still ahead", disk: "20", live: "7", later: "9", before: 21, after: 21},
		{name: "previously loaded serial unavailable", disk: "7", live: "20", before: 21, wantErr: ErrDraftSerialUnavailable},
		{name: "control unavailable throughout", disk: "7", before: 8, wantErr: ErrDraftSerialUnavailable},
		{name: "BIND confirms absence", disk: "7", live: "unloaded", later: "unloaded", before: 8, after: 8},
		{name: "incomparable live serial", disk: "7", live: "20", later: "2147483655", before: 21, wantErr: ErrDraftSerialOrder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, path, livePath, change := draftSerialFixture(t, tc.disk, tc.live)
			if tc.whileValidating {
				cfg.Tools.CheckConf = filepath.Join(cfg.WorkDir, "test-checkconf")
				writeExecutable(t, cfg.Tools.CheckConf, "#!/bin/sh\nprintf '%s' '"+tc.later+"' > '"+livePath+"'\n")
			}
			b := openInstance(t, cfg)
			draft, err := b.ProposeDraft(t.Context(), change)
			if err != nil {
				t.Fatal(err)
			}
			assertProposedSerial(t, draft.Preview(), change.Zone, tc.before)
			original := serialFixtureMaster(tc.disk)
			if !tc.whileValidating {
				writeFile(t, livePath, tc.later)
			}
			result, err := b.ApplyDraft(t.Context(), draft)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("apply returned %+v, %v, want %v", result, err, tc.wantErr)
			}
			if tc.wantErr == nil {
				if result.TransactionID == "" || !result.Validation.Passed() || result.Conflict != nil {
					t.Fatalf("valid application returned %+v", result)
				}
				assertFileText(t, path, strings.Replace(serialFixtureMaster(strconv.FormatUint(uint64(tc.after), 10)), "192.0.2.2\n", "192.0.2.20\n", 1))
				return
			}
			assertFileText(t, path, original)
			if result.TransactionID != "" {
				t.Fatalf("stale candidate installed a transaction: %+v", result)
			}
			if tc.wantErr != ErrDraftConflict {
				if result.Conflict != nil {
					t.Fatalf("unexpected confirmation for an invalid serial: %+v", result.Conflict)
				}
				return
			}
			if result.Conflict == nil || !result.Conflict.Validation.Passed() {
				t.Fatalf("updated preview was not returned and validated: %+v", result)
			}
			assertProposedSerial(t, *result.Conflict, change.Zone, tc.after)
			fresh, err := b.ProposeDraft(t.Context(), change)
			if err != nil {
				t.Fatal(err)
			}
			assertProposedSerial(t, fresh.Preview(), change.Zone, tc.after)
			if applied, err := b.ApplyDraft(t.Context(), fresh); err != nil || applied.TransactionID == "" {
				t.Fatalf("confirmed draft did not apply: %+v, %v", applied, err)
			}
			assertFileText(t, path, strings.Replace(serialFixtureMaster(strconv.FormatUint(uint64(tc.after), 10)), "192.0.2.2\n", "192.0.2.20\n", 1))
		})
	}
}

func TestLateSharedSOAInput(t *testing.T) {
	cfg := transactionTestConfig(t)
	cfg.DNSTargets = []DNSViewTarget{
		{View: "internal", Address: netip.MustParseAddrPort("127.0.0.1:53")},
	}
	cfg.Tools.RNDC = filepath.Join(cfg.WorkDir, "test-rndc")
	writeExecutable(t, cfg.Tools.RNDC, `#!/bin/sh
case "$*" in
'zonestatus example.test. IN internal') serial=10 ;;
'zonestatus example.test. IN public') serial=80 ;;
*) exit 99 ;;
esac
printf '%s\n' 'name: example.test.' 'type: primary' "serial: $serial" 'secure: no'
`)
	writeFile(t, cfg.MainConfig, `view "internal" { zone "example.test" { type primary; file "internal.db"; }; };
view "public" { zone "example.test" { type primary; file "public.db"; }; };
`)
	const records = "$TTL 5m\n$INCLUDE \"soa.inc\"\n@ NS ns\nns A 192.0.2.1\nwww A 192.0.2.2\n"
	const originalSOA = "@ SOA ns hostmaster 10 1h 15m 1w 5m\n"
	soa := filepath.Join(cfg.WorkDir, "soa.inc")
	writeFile(t, soa, originalSOA)
	internal := filepath.Join(cfg.WorkDir, "internal.db")
	writeFile(t, internal, records)
	public := filepath.Join(cfg.WorkDir, "public.db")
	writeFile(t, public, serialFixtureMaster("80"))
	b := openInstance(t, cfg)
	id := ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	draft, err := b.ProposeDraft(t.Context(), DraftChange{Zone: id, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.3")}})
	if err != nil {
		t.Fatal(err)
	}
	assertProposedSerial(t, draft.Preview(), id, 11)
	writeFile(t, public, records)
	result, err := b.ActivateDraft(t.Context(), draft)
	if !errors.Is(err, ErrDraftConflict) || result.Conflict == nil || result.TransactionID != "" {
		t.Fatalf("new shared SOA reference was skipped: transaction=%t conflict=%t err=%v", result.TransactionID != "", result.Conflict != nil, err)
	}
	assertProposedSerial(t, *result.Conflict, id, 81)
	assertProposedSerial(t, *result.Conflict, ZoneID{View: "public", Class: "IN", Name: "example.test."}, 81)
	assertFileText(t, soa, originalSOA)
	assertFileText(t, internal, records)
}

func assertProposedSerial(t *testing.T, preview DraftPreview, id ZoneID, want uint32) {
	t.Helper()
	for _, zone := range preview.Zones {
		if zone.ID == id {
			if zone.ProposedSerial == nil || *zone.ProposedSerial != want {
				t.Fatalf("zone %v has proposed serial %v, want %d", id, zone.ProposedSerial, want)
			}
			return
		}
	}
	t.Fatalf("missing zone %v in preview", id)
}

func serialFixtureMaster(serial string) string {
	return strings.Replace(masterApex, "hostmaster 1", "hostmaster "+serial, 1) + "www A 192.0.2.2\n"
}

func draftSerialFixture(t *testing.T, disk, live string) (Config, string, string, DraftChange) {
	t.Helper()
	cfg := transactionTestConfig(t)
	writeFile(t, cfg.MainConfig, `zone "example.test" { type primary; file "base.db"; };`)
	path := filepath.Join(cfg.WorkDir, "base.db")
	writeFile(t, path, serialFixtureMaster(disk))
	livePath := filepath.Join(cfg.WorkDir, "live-serial")
	writeFile(t, livePath, live)
	cfg.Tools.RNDC = filepath.Join(cfg.WorkDir, "test-rndc")
	writeExecutable(t, cfg.Tools.RNDC, `#!/bin/sh
[ "$*" = 'zonestatus example.test. IN _default' ] || exit 99
serial=$(/bin/cat '`+livePath+`')
if [ "$serial" = unloaded ]; then
    printf '%s\n' "rndc: 'zonestatus' failed: zone not loaded" >&2
    exit 1
fi
[ -n "$serial" ] || exit 1
printf '%s\n' 'name: example.test.' 'type: primary' "serial: $serial" 'secure: no'
`)
	id := ZoneID{View: DefaultView, Class: "IN", Name: "example.test."}
	change := DraftChange{Zone: id, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.20")}}
	return cfg, path, livePath, change
}

func writeExecutable(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
}
