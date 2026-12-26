//go:build bindintegration

package bind

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const candidateApex = "$TTL 300\n@ SOA ns hostmaster 1 1h 15m 1w 5m\n@ NS ns\nns A 192.0.2.1\n"

func testDraftBINDValidation(t *testing.T, tools Tools) {
	const view = "queries"
	existing, _ := NewZoneID(view, "IN", "existing.test.")
	added, _ := NewZoneID(view, "IN", "added.test.")
	for _, name := range []string{
		"valid", "remove zone with includes", "retargeted surviving include", "masterfile quoting and line endings", "bad configuration", "bad masterfile", "bad master include",
		"unreadable configuration", "unreadable master include", "ungranted master include", "stale draft", "retargeted include",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Tools = tools
			cfg.Tools.RNDC = "/bin/false"
			configRoot := cfg.WorkDir
			cfg.WorkDir = makeDir(t, configRoot, "initial")
			working := makeDir(t, configRoot, "effective")
			cfg.WriteRoots = append(cfg.WriteRoots, configRoot)
			cfg.StateDir = makeDir(t, cfg.StateDir, "check state [qa]")
			absolute := filepath.Join(configRoot, "absolute.conf")
			writeFile(t, cfg.MainConfig, "include \"bootstrap.conf\";\ninclude \""+absolute+"\";\n")
			writeFile(t, filepath.Join(cfg.WorkDir, "bootstrap.conf"), "include \"where.conf\";\noptions { directory \"../effective\"; recursion no; };\n")
			writeFile(t, filepath.Join(cfg.WorkDir, "where.conf"), "acl initial { any; };\n")
			effectiveInclude := filepath.Join(working, "where.conf")
			const effectiveACL = "acl effective { any; };\n"
			if name == "retargeted surviving include" {
				target := filepath.Join(working, "where-original.conf")
				writeFile(t, target, effectiveACL)
				link(t, target, effectiveInclude)
			} else {
				writeFile(t, effectiveInclude, effectiveACL)
			}
			writeFile(t, absolute, "include \"where.conf\";\nview \"queries\" { match-clients { initial; effective; };\n include \"zones.conf\";\n};\n")
			zoneConf := filepath.Join(working, "zones.conf")
			zoneText := "zone \"existing.test\" { type primary; include \"file.conf\"; \"data/existing.db\"; };\n"
			writeFile(t, zoneConf, zoneText)
			writeFile(t, filepath.Join(working, "file.conf"), "include \"file-leaf.conf\";\n")
			writeFile(t, filepath.Join(working, "file-leaf.conf"), "file")
			masterPath := filepath.Join(makeDir(t, working, "data"), "existing.db")
			masterText := candidateApex + "$INCLUDE records.inc\n"
			writeFile(t, masterPath, masterText)
			relative := filepath.Join(working, "records.inc")
			absoluteRecord := filepath.Join(cfg.ManagedZonesDir, "www.inc")
			writeFile(t, relative, "$INCLUDE \""+absoluteRecord+"\"\n")
			const originalRecord = "www A 192.0.2.2\n"
			writeFile(t, absoluteRecord, originalRecord)
			addedMaster := filepath.Join(cfg.ManagedZonesDir, "new.db")
			var alias string
			if name == "retargeted include" {
				alias = filepath.Join(working, "alias.inc")
				link(t, absoluteRecord, alias)
				writeFile(t, relative, "$INCLUDE alias.inc\n")
			}

			instance := openInstance(t, cfg)
			checkOriginal := func(load bool, wantFailure bool) commandResult {
				t.Helper()
				args := []string{"-c"}
				if load {
					args = append(args, "-z")
				}
				output, err := instance.runner.runCaptured(t.Context(), cfg.WorkDir, nil, tools.CheckConf, append(args, cfg.MainConfig)...)
				if (err != nil) != wantFailure {
					t.Fatalf("direct BIND check %v returned %v: %s%s", args, err, output.stdout, output.stderr)
				}
				return output
			}

			checkOriginal(true, false)
			newMasterText := candidateApex
			switch name {
			case "masterfile quoting and line endings":
				writeFile(t, masterPath, strings.ReplaceAll(candidateApex, "\n", "\r")+`"$INCLUDE""records.inc"`+"\n")
				checkOriginal(true, false)
			case "bad configuration":
				const invalidConfig = "\nprivate-config-keyword yes;\n"
				zoneText += invalidConfig
				writeFile(t, zoneConf, zoneText)
				checkOriginal(false, true)
			case "bad masterfile":
				newMasterText += "bad_name A 192.0.2.6\n"
				// Compare with BIND's ordinary load, using an otherwise
				// identical set of changes on the disposable fixture.
				writeFile(t, addedMaster, newMasterText)
				writeFile(t, zoneConf, zoneText+"zone \"added.test\" { type primary; file \""+addedMaster+"\"; };\n")
				checkOriginal(true, true)
				writeFile(t, zoneConf, zoneText)
				if err := os.Remove(addedMaster); err != nil {
					t.Fatal(err)
				}
			case "bad master include":
				writeFile(t, absoluteRecord, "www A 192.0.2.999\n")
				checkOriginal(true, true)
			case "ungranted master include":
				outside := filepath.Join(t.TempDir(), "outside.inc")
				writeFile(t, outside, originalRecord)
				link(t, outside, filepath.Join(working, "outside.inc"))
				writeFile(t, relative, "$INCLUDE outside.inc\n")
				checkOriginal(true, false)
			}

			changes := []DraftChange{{Zone: added, Declaration: DraftCreate, MasterFile: addedMaster, MasterText: newMasterText}}
			if name == "remove zone with includes" || name == "retargeted surviving include" {
				changes = []DraftChange{{Zone: existing, Declaration: DraftRemove}}
			}
			if name == "valid" || name == "stale draft" || name == "retargeted include" {
				changes = append(changes, DraftChange{Zone: existing, RRsets: []RRsetChange{
					changeRRset("www", dns.TypeA, 300, "192.0.2.12"),
				}})
			}
			draft, err := instance.ProposeDraft(t.Context(), changes...)
			if err != nil {
				t.Fatal(err)
			}
			bases := draft.BaseRevisions()

			switch name {
			case "unreadable configuration":
				if err := os.Chmod(absolute, 0); err != nil {
					t.Fatal(err)
				}
				checkOriginal(false, true)
			case "unreadable master include":
				if err := os.Chmod(absoluteRecord, 0); err != nil {
					t.Fatal(err)
				}
				checkOriginal(true, true)
			case "stale draft":
				writeFile(t, absoluteRecord, "www A 192.0.2.99\n")
			case "retargeted include":
				newTarget := filepath.Join(cfg.ManagedZonesDir, "destination.inc")
				writeFile(t, newTarget, originalRecord)
				if err := os.Remove(alias); err != nil {
					t.Fatal(err)
				}
				link(t, newTarget, alias)
			case "retargeted surviving include":
				newTarget := filepath.Join(working, "where-new.conf")
				writeFile(t, newTarget, effectiveACL)
				if err := os.Remove(effectiveInclude); err != nil {
					t.Fatal(err)
				}
				link(t, newTarget, effectiveInclude)
			}

			result, err := instance.ValidateDraft(t.Context(), draft)
			switch name {
			case "valid":
				if err != nil || !result.Passed() || len(result.Checks) != 4 {
					t.Fatalf("candidate check = %+v, %v", result, err)
				}
				if data, err := os.ReadFile(absoluteRecord); err != nil || string(data) != originalRecord {
					t.Fatalf("validation modified live records: %q, %v", data, err)
				}
			case "masterfile quoting and line endings":
				if err != nil || !result.Passed() || len(result.Checks) != 3 {
					t.Fatalf("candidate check = %+v, %v", result, err)
				}
			case "remove zone with includes":
				if err != nil || !result.Passed() || len(result.Checks) != 2 {
					t.Fatalf("candidate check = %+v, %v", result, err)
				}
				if data, err := os.ReadFile(masterPath); err != nil || string(data) != masterText {
					t.Fatalf("validation modified the existing masterfile: %q, %v", data, err)
				}
			case "bad configuration", "bad masterfile", "bad master include":
				want := Source{File: zoneConf, Line: 3}
				switch name {
				case "bad masterfile":
					want = Source{File: addedMaster, Line: 5}
				case "bad master include":
					want = Source{File: absoluteRecord, Line: 1}
				}
				if err != nil || result.Passed() || !hasDraftDiagnostic(result, want) {
					t.Fatalf("candidate check = %+v, %v, want diagnostic at %s:%d", result, err, want.File, want.Line)
				}
			case "unreadable configuration":
				var diagnostic *ConfigError
				if !errors.Is(err, fs.ErrPermission) || !errors.As(err, &diagnostic) ||
					diagnostic.Source.File != cfg.MainConfig || diagnostic.Source.Line != 2 {
					t.Fatalf("candidate check = %+v, %v", result, err)
				}
			case "unreadable master include", "ungranted master include":
				want := fs.ErrPermission
				if name == "ungranted master include" {
					want = ErrOutsideRoots
				}
				var diagnostic *MasterFileError
				if !errors.Is(err, want) || !errors.As(err, &diagnostic) ||
					diagnostic.Source.File != relative || diagnostic.Source.Line != 1 {
					t.Fatalf("candidate check = %+v, %v", result, err)
				}
			case "stale draft", "retargeted include", "retargeted surviving include":
				if !errors.Is(err, ErrDraftConflict) {
					t.Fatalf("candidate check = %+v, %v", result, err)
				}
			}
			if !slices.Equal(draft.BaseRevisions(), bases) {
				t.Fatal("validation changed the draft's revisions")
			}
			if data, err := os.ReadFile(zoneConf); err != nil || string(data) != zoneText {
				t.Fatalf("validation modified live configuration: %q, %v", data, err)
			}
			if _, err := os.Stat(addedMaster); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("validation created the live zone: %v", err)
			}
			if entries, err := os.ReadDir(cfg.StateDir); err != nil || len(entries) != 0 {
				t.Fatalf("candidate workspace was not removed: %v, %v", entries, err)
			}
		})
	}
}

func hasDraftDiagnostic(result DraftValidation, source Source) bool {
	for _, check := range result.Checks {
		for _, diagnostic := range check.Diagnostics {
			if diagnostic.Source.File == source.File && diagnostic.Source.Line == source.Line &&
				!strings.Contains(diagnostic.Message, "private-config-keyword") {
				return true
			}
		}
	}
	return false
}
