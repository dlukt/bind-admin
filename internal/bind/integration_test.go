//go:build bindintegration

package bind

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func isolatedBindConfig(t *testing.T) Config {
	t.Helper()
	workDir := os.Getenv("BIND_FIXTURE_DIR")
	if workDir == "" {
		t.Skip("run with the isolated BIND fixture through make test-bind")
	}
	stateDir := t.TempDir()
	zoneDir := filepath.Join(workDir, "zones")
	env := map[string]string{
		"BIND_NAMED_CONF":        filepath.Join(workDir, "named.conf"),
		"BIND_WORK_DIR":          workDir,
		"BIND_MANAGED_ZONES_DIR": zoneDir,
		"BIND_READ_ROOTS":        workDir,
		"BIND_WRITE_ROOTS":       zoneDir,
		"BIND_ADMIN_STATE_DIR":   stateDir,
		"BIND_RNDC_CONF":         filepath.Join(workDir, "rndc.conf"),
		"BIND_RNDC_SERVER":       "127.0.0.1",
		"BIND_RNDC_PORT":         "19530",
		"BIND_STATUS_LOG":        filepath.Join(workDir, "named.log"),
	}
	if os.Getenv("BIND_TEST_VARIANT") == "isc" {
		env["BIND_NAMED"] = "/usr/local/sbin/named"
		env["BIND_NAMED_CHECKCONF"] = "/usr/local/bin/named-checkconf"
		env["BIND_NAMED_CHECKZONE"] = "/usr/local/bin/named-checkzone"
		env["BIND_RNDC"] = "/usr/local/sbin/rndc"
	}
	cfg, err := ConfigFromEnv(func(name string) string { return env[name] })
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestIsolatedBind(t *testing.T) {
	cfg := isolatedBindConfig(t)
	workDir, zoneDir := cfg.WorkDir, cfg.ManagedZonesDir
	instance := openInstance(t, cfg)
	report := instance.Probe(t.Context())
	want := Capabilities{
		ReadConfiguration:  true,
		CheckConfiguration: true,
		CheckZone:          true,
		ControlStatus:      true,
		WriteManagedZones:  true,
		StoreAppState:      true,
	}
	if report.Capabilities != want || report.WorkingDir.Path != workDir {
		t.Fatalf("isolated setup probe = %+v", report)
	}
	if !strings.HasPrefix(report.Tools.Named.Version, "9.20.") {
		t.Fatalf("unexpected named version %q", report.Tools.Named.Version)
	}
	if os.Getenv("BIND_TEST_VARIANT") == "isc" && report.Tools.Named.Version != "9.20.32" {
		t.Fatalf("unexpected ISC reference version %q", report.Tools.Named.Version)
	}
	t.Logf("verified setup against BIND %s", report.Tools.Named.Version)

	out, err := instance.Status(t.Context())
	if err != nil || !strings.Contains(out, "server is up and running") {
		t.Fatalf("isolated rndc status = %q, %v", out, err)
	}

	live, err := instance.ServiceStatus(t.Context())
	if err != nil || live.Zones == nil || *live.Zones != 2 || live.TransfersRunning == nil || *live.TransfersRunning != 0 {
		t.Fatalf("isolated service status = %+v, %v", live, err)
	}

	inv, err := instance.Inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listed, err := instance.runner.run(t.Context(), workDir, cfg.Tools.CheckConf, "-l", cfg.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(listed.stdout), "\n")
	if len(lines) != 3 || len(inv.Zones) != len(lines) || len(inv.Views) != 3 {
		t.Fatalf("inventory has %d zones in %d views, named-checkconf lists %q", len(inv.Zones), len(inv.Views), listed.stdout)
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 4 || len(fields) > 5 {
			t.Fatalf("unexpected named-checkconf zone declaration %q", line)
		}
		id, err := NewZoneID(fields[2], fields[1], fields[0])
		if err != nil {
			t.Fatal(err)
		}
		zone := requireZone(t, inv, id)
		if string(zone.Type) != fields[3] {
			t.Fatalf("zone %v has type %q, named-checkconf reports %q", id, zone.Type, fields[3])
		}
		assertOption(t, zone.EffectiveOptions, "notify", filepath.Join(workDir, "conf", "options.conf"), "no")
		if zone.Type == ZoneInView {
			want := ZoneID{View: "internal", Class: id.Class, Name: id.Name}
			if len(fields) != 5 || zone.InView == nil || *zone.InView != want || zone.InView.View != fields[4] {
				t.Fatalf("zone %v references %+v, named-checkconf lists %q", id, zone.InView, line)
			}
			assertOption(t, zone.EffectiveOptions, "allow-transfer", filepath.Join(workDir, "conf", "internal-zones.conf"), "{ none; }")
			continue
		}
		if zone.MasterFile == nil ||
			zone.MasterFile.Path != filepath.Join(zoneDir, id.View+".db") {
			t.Fatalf("zone %v has source %+v", id, zone.MasterFile)
		}
	}

	t.Run("split_includes", func(t *testing.T) {
		testInventorySplitIncludes(t, cfg.Tools.CheckConf)
		testInventoryNestedSplitIncludes(t, cfg.Tools.CheckConf)
	})

	t.Run("zone_declarations", func(t *testing.T) {
		testZoneDeclarationsWithBIND(t, cfg.Tools.CheckConf)
	})
	t.Run("candidate_validation", func(t *testing.T) {
		testDraftBINDValidation(t, cfg.Tools)
	})
	t.Run("typed_rrsets_and_master_source", func(t *testing.T) {
		testTypedRRsetsAndMasterSource(t, cfg.Tools)
	})
	t.Run("file_transaction", func(t *testing.T) {
		testDraftApplyWithBIND(t, cfg.Tools)
	})

	for view, serial := range map[string]uint32{"internal": 1, "public": 2} {
		id, err := NewZoneID(view, "IN", "example.test.")
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := instance.ZoneStatus(t.Context(), requireZone(t, inv, id))
		if err != nil || runtime.Serial != serial || runtime.Signed || runtime.Loaded.IsZero() {
			t.Fatalf("isolated zone status in %s = %+v, %v", view, runtime, err)
		}
	}
	t.Run("draft_preview", func(t *testing.T) {
		internal, _ := NewZoneID("internal", "IN", "example.test.")
		public, _ := NewZoneID("public", "IN", "example.test.")
		// Change only the files so that one is ahead and the other is
		// behind the serial in the running, view-specific instance.
		for view, serials := range map[string][2]string{"internal": {"1", "12"}, "public": {"2", "4294967295"}} {
			path := filepath.Join(zoneDir, view+".db")
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { writeFile(t, path, string(original)) })
			writeFile(t, path, strings.Replace(string(original), "( "+serials[0]+" ", "( "+serials[1]+" ", 1))
		}
		draft, err := instance.ProposeDraft(t.Context(),
			DraftChange{Zone: internal, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.11")}},
			DraftChange{Zone: public, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "198.51.100.11")}},
		)
		if err != nil {
			t.Fatal(err)
		}
		preview := draft.Preview()
		if preview.Reconfigure || !slices.Equal(preview.Reload, []ZoneID{internal, public}) || len(preview.Files) != 2 {
			t.Fatalf("unexpected activation plan: %+v", preview)
		}
		assertProposedSerial(t, preview, internal, 13)
		assertProposedSerial(t, preview, public, 3)
		shared, _ := NewZoneID("shared", "IN", "example.test.")
		assertProposedSerial(t, preview, shared, 13)
		for _, zone := range preview.Zones {
			want, ok := map[ZoneID]uint32{internal: 1, public: 2}[zone.ID]
			if ok && (zone.ActiveSerial == nil || *zone.ActiveSerial != want) {
				t.Fatalf("unexpected live serial for %v: %v", zone.ID, zone.ActiveSerial)
			}
		}
		result, err := instance.ApplyDraft(t.Context(), draft)
		if err != nil || result.TransactionID == "" || !result.Validation.Passed() {
			t.Fatalf("apply serial candidate: %+v, %v", result, err)
		}
		for id, serials := range map[ZoneID][2]uint32{internal: {1, 13}, public: {2, 3}} {
			zone := requireZone(t, inv, id)
			master, err := instance.ReadMasterFile(t.Context(), workDir, id, zone.MasterFile.Path)
			if err != nil {
				t.Fatal(err)
			}
			soa := masterSet(t, master, id.Name, dns.TypeSOA).Records[0].RR.(*dns.SOA)
			if soa.Serial != serials[1] {
				t.Fatalf("installed serial in %s = %d, want %d", id.View, soa.Serial, serials[1])
			}
			status, err := instance.ZoneStatus(t.Context(), zone)
			if err != nil || status.Serial != serials[0] {
				t.Fatalf("loaded serial in %s = %d, %v, want %d", id.View, status.Serial, err, serials[0])
			}
		}
	})

	if events, err := instance.ReadStatusLog(t.Context()); err != nil || len(events) != 0 {
		t.Fatalf("unexpected status events for healthy zones = %+v, %v", events, err)
	}
	t.Run("activation", func(t *testing.T) {
		testDraftActivationWithBIND(t, cfg)
	})
	t.Run("dynamic_updates", func(t *testing.T) {
		testDynamicUpdatesWithBIND(t, cfg)
	})

	// Verify actual directory permissions and a failed control connection
	// with the same unprivileged user as the live smoke test.
	if err := os.Chmod(zoneDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(zoneDir, 0o700); err != nil {
			t.Error(err)
		}
	})
	cfg.RNDC.Port += 2
	cfg.ReadRoots = append(cfg.ReadRoots, filepath.Join(workDir, "missing"))
	degraded := openInstance(t, cfg).Probe(t.Context())
	want.WriteManagedZones = false
	want.ControlStatus = false
	if degraded.Capabilities != want ||
		degraded.WriteRoots[0].Problem != "permission denied" ||
		degraded.ReadRoots[1].Problem != "path does not exist" {
		t.Fatalf("degraded setup probe = %+v", degraded)
	}
}
