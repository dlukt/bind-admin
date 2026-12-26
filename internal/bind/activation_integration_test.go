//go:build bindintegration

package bind

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
)

func testDraftActivationWithBIND(t *testing.T, cfg Config) {
	cfg.WriteRoots = []string{cfg.WorkDir}
	address := netip.MustParseAddrPort("127.0.0.1:15353")
	cfg.DNSTargets = []DNSViewTarget{
		{View: "internal", Address: address, Source: netip.MustParseAddr("127.0.0.2")},
		{View: "shared", Address: address, Source: netip.MustParseAddr("127.0.0.3")},
		{View: "public", Address: address, Source: netip.MustParseAddr("127.0.0.1")},
	}
	b := openInstance(t, cfg)
	internal := ZoneID{View: "internal", Class: "IN", Name: "example.test."}
	shared := ZoneID{View: "shared", Class: "IN", Name: "example.test."}
	public := ZoneID{View: "public", Class: "IN", Name: "example.test."}
	created := ZoneID{View: "public", Class: "IN", Name: "created.test."}
	create := DraftChange{
		Zone: created, Declaration: DraftCreate, MasterFile: "created.db", MasterText: serialFixtureMaster("15"),
	}
	edit := func(zone ZoneID, ip string) DraftChange {
		return DraftChange{Zone: zone, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, ip)}}
	}
	t.Run("targeted_reload", func(t *testing.T) {
		result := activateChecked(t, b, edit(internal, "192.0.2.11"))
		assertActiveZone(t, result.Activation.Attempted, internal, 2)
		assertActiveZone(t, result.Activation.Attempted, shared, 2)
		assertDNSAddress(t, b, internal, "192.0.2.11")
		assertDNSAddress(t, b, public, "198.51.100.10")
	})
	t.Run("reconfig_and_reload", func(t *testing.T) {
		result := activateChecked(t, b, create, edit(internal, "192.0.2.12"))
		assertActiveZone(t, result.Activation.Attempted, created, 15)
		assertActiveZone(t, result.Activation.Attempted, internal, 3)
		assertDNSAddress(t, b, created, "192.0.2.2")
		assertDNSAddress(t, b, internal, "192.0.2.12")
	})
	t.Run("reconfig_removes_zone", func(t *testing.T) {
		result := activateChecked(t, b, DraftChange{Zone: created, Declaration: DraftRemove})
		observation := result.Activation.Attempted[0]
		if observation.ControlState != "absent" || !observation.DNSVerified {
			t.Fatalf("removed zone is still observable: %+v", observation)
		}
		assertFileText(t, filepath.Join(cfg.ManagedZonesDir, "created.db"), create.MasterText)
	})
	t.Run("reload_failure", func(t *testing.T) {
		readOnly := cfg
		readOnly.RNDC.Port = 19531
		control := openInstance(t, readOnly)
		draft, err := control.ProposeDraft(t.Context(), edit(public, "198.51.100.19"))
		if err != nil {
			t.Fatal(err)
		}
		result, err := control.ActivateDraft(t.Context(), draft)
		if !errors.Is(err, ErrDraftActivation) || !errors.Is(err, ErrDraftRecovery) || result.Activation == nil ||
			result.Activation.Failure == nil || result.Activation.Failure.Operation != "reload" ||
			result.Activation.FileState != "restored" || result.Activation.Recovery == nil ||
			result.Activation.Recovery.Failure.Operation != "reload" {
			t.Fatalf("read-only RNDC activation = %+v / %+v, %v", result, result.Activation, err)
		}
		if got := result.Activation.Recovery.Zones[0].RestoreSerial; got == nil || *got != 4 {
			t.Fatalf("recovery serial = %v, want 4", got)
		}
		assertDNSAddress(t, b, public, "198.51.100.10")
		recovered := recoverChecked(t, b)
		assertActiveZone(t, recovered.Activation.Restored, public, 4)
	})
	t.Run("wrong_view_can_serve_the_same_serial", func(t *testing.T) {
		wrongView := cfg
		wrongView.DNSTargets = append([]DNSViewTarget(nil), cfg.DNSTargets...)
		wrongView.DNSTargets[0].Source = netip.MustParseAddr("127.0.0.4")
		control := openInstance(t, wrongView)
		draft, err := control.ProposeDraft(t.Context(), edit(internal, "192.0.2.19"))
		if err != nil {
			t.Fatal(err)
		}
		result, err := control.ActivateDraft(t.Context(), draft)
		if !errors.Is(err, ErrDraftDNSAnswer) || !errors.Is(err, ErrDraftRecovery) || result.Activation == nil ||
			result.Activation.Failure == nil || result.Activation.Failure.Operation != "dns" ||
			result.Activation.Failure.Zone != internal || result.Activation.FileState != "restored" {
			t.Fatalf("wrong-view verification = %+v / %+v, %v", result, result.Activation, err)
		}
		seen := result.Activation.Attempted[0]
		if seen.LoadedSerial == nil || *seen.LoadedSerial != 4 || seen.DNSSerial == nil || *seen.DNSSerial != 4 || seen.DNSVerified {
			t.Fatalf("wrong view served the candidate serial without the candidate A record: %+v", seen)
		}
		recovered := recoverChecked(t, b)
		assertActiveZone(t, recovered.Activation.Restored, internal, 5)
		assertActiveZone(t, recovered.Activation.Restored, shared, 5)
		assertDNSAddress(t, b, internal, "192.0.2.12")
	})
	t.Run("interrupted_after_publication_at_wraparound", func(t *testing.T) {
		restart := ZoneID{View: "public", Class: "IN", Name: "restart.test."}
		activateChecked(t, b, DraftChange{Zone: restart, Declaration: DraftCreate, MasterFile: "restart.db", MasterText: serialFixtureMaster("4294967294")})
		encoded, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInterruptedActivationHelper$")
		child.Env = append(os.Environ(), "BIND_ACTIVATION_TEST_CHILD="+string(encoded))
		if output, err := child.CombinedOutput(); child.ProcessState == nil || child.ProcessState.ExitCode() != 81 {
			t.Fatalf("activation subprocess = %v, %s", err, output)
		}
		assertDNSAddress(t, b, restart, "192.0.2.21")
		pending, err := b.PendingFileTransaction()
		if err != nil || pending == nil || pending.Activation == nil {
			t.Fatalf("lost interrupted activation: %+v, %v", pending, err)
		}
		master := filepath.Join(cfg.ManagedZonesDir, "restart.db")
		candidate, err := os.ReadFile(master)
		if err != nil {
			t.Fatal(err)
		}
		external := string(candidate) + "; external edit\n"
		writeFile(t, master, external)
		conflicted, err := b.RecoverDraftActivation(t.Context())
		if !errors.Is(err, ErrDraftConflict) || conflicted.Activation == nil ||
			conflicted.Activation.FileState != "conflict" || conflicted.Activation.Recovery == nil ||
			conflicted.Activation.Recovery.Failure.Path != master {
			t.Fatalf("recovery overwrote a newer revision: %+v / %+v, %v", conflicted, conflicted.Activation, err)
		}
		assertFileText(t, master, external)
		assertDNSAddress(t, b, restart, "192.0.2.21")
		writeFile(t, master, string(candidate))
		recovered := recoverChecked(t, openInstance(t, cfg))
		if recovered.TransactionID != pending.ID {
			t.Fatalf("recovered %q, want %q", recovered.TransactionID, pending.ID)
		}
		assertActiveZone(t, recovered.Activation.Restored, restart, 0)
		assertDNSAddress(t, b, restart, "192.0.2.2")
		rebooted, err := b.RecoverDraftActivation(t.Context())
		if err != nil || rebooted.TransactionID != "" {
			t.Fatalf("completed recovery ran again: %+v, %v", rebooted, err)
		}
		deleted := activateChecked(t, b, DraftChange{Zone: restart, RRsets: []RRsetChange{{Owner: "www", Type: dns.TypeA}}})
		assertActiveZone(t, deleted.Activation.Attempted, restart, 1)
		target, err := b.dnsViewTarget(restart)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := queryView(t.Context(), target, dns.ClassINET, "www."+restart.Name, dns.TypeA)
		if err != nil || answer.Rcode != dns.RcodeNameError || !answer.Authoritative {
			t.Fatalf("removed RRset was still observable: %v, %v", answer, err)
		}
	})
}

func TestInterruptedActivationHelper(t *testing.T) {
	raw := os.Getenv("BIND_ACTIVATION_TEST_CHILD")
	if raw == "" {
		t.Skip("activation crash subprocess")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	b := openInstance(t, cfg)
	id := ZoneID{View: "public", Class: "IN", Name: "restart.test."}
	ctx := t.Context()
	draft, err := b.ProposeDraft(ctx, DraftChange{Zone: id, RRsets: []RRsetChange{changeRRset("www", dns.TypeA, 300, "192.0.2.21")}})
	if err != nil {
		t.Fatal(err)
	}
	validation, err := b.ValidateDraft(ctx, draft)
	if err != nil || !validation.Passed() {
		t.Fatalf("candidate validation = %+v, %v", validation, err)
	}
	state, err := b.openFileTransactionState(true)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := lockFileTransactions(ctx, state)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	plan, err := b.planDraftActivation(ctx, draft)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := b.prepareFileTransaction(ctx, state, draft, plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := syncDirectory(state); err != nil {
		t.Fatal(err)
	}
	if changed, err := b.installDraftFiles(ctx, draft, tx); !changed || err != nil {
		t.Fatalf("install draft = %t, %v", changed, err)
	}
	if err := markActivationStarted(state); err != nil {
		t.Fatal(err)
	}
	if _, err := b.runRNDC(ctx, "reload", id.Name, id.Class, id.View); err != nil {
		t.Fatal(err)
	}
	assertDNSAddress(t, b, id, "192.0.2.21")
	os.Exit(81)
}

func activateChecked(t *testing.T, b *Instance, changes ...DraftChange) DraftApplication {
	t.Helper()
	draft, err := b.ProposeDraft(t.Context(), changes...)
	if err != nil {
		t.Fatal(err)
	}
	result, err := b.ActivateDraft(t.Context(), draft)
	if err != nil || result.Activation == nil || result.Activation.Outcome != "active" ||
		result.Activation.FileState != "candidate" || result.TransactionID == "" || !result.Validation.Passed() {
		t.Fatalf("activation = %+v / %+v, %v", result, result.Activation, err)
	}
	return result
}

func recoverChecked(t *testing.T, b *Instance) DraftApplication {
	t.Helper()
	recovered, err := b.RecoverDraftActivation(t.Context())
	if err != nil || recovered.Activation == nil || recovered.Activation.Outcome != "restored" ||
		recovered.Activation.FileState != "restored" {
		t.Fatalf("activation recovery = %+v / %+v, %v", recovered, recovered.Activation, err)
	}
	return recovered
}

func assertActiveZone(t *testing.T, observations []DraftZoneObservation, id ZoneID, serial uint32) {
	t.Helper()
	for _, observation := range observations {
		if observation.Zone == id && observation.LoadedSerial != nil && *observation.LoadedSerial == serial &&
			observation.DNSSerial != nil && *observation.DNSSerial == serial && observation.DNSVerified {
			return
		}
	}
	t.Fatalf("zone %v did not serve serial %d: %+v", id, serial, observations)
}

func assertDNSAddress(t *testing.T, b *Instance, id ZoneID, ip string) {
	t.Helper()
	target, err := b.dnsViewTarget(id)
	if err != nil {
		t.Fatal(err)
	}
	message, err := queryView(t.Context(), target, dns.ClassINET, "www."+id.Name, dns.TypeA)
	if err != nil {
		t.Fatal(err)
	}
	if !message.Authoritative || len(message.Answer) != 1 {
		t.Fatalf("unexpected DNS answer for %v: %s", id, message)
	}
	address, ok := message.Answer[0].(*dns.A)
	if !ok || address.A.String() != ip {
		t.Fatalf("DNS answer for %v = %s, want A %s", id, message, ip)
	}
}
