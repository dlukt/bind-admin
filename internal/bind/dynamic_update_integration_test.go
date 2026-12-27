//go:build bindintegration

package bind

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func testDynamicUpdatesWithBIND(t *testing.T, cfg Config) {
	if os.Getenv("BIND_DYNAMIC_TEST") != "1" {
		t.Skip("run with the isolated dynamic BIND fixture through make test-bind")
	}
	internal := ZoneID{View: "internal", Class: "IN", Name: "dynamic.test."}
	public := ZoneID{View: "public", Class: "IN", Name: internal.Name}
	address := netip.MustParseAddrPort("127.0.0.1:15354")
	cfg.MainConfig = filepath.Join(cfg.WorkDir, "dynamic/named.conf")
	cfg.RNDC.Port = 19540
	cfg.DNSTargets = []DNSViewTarget{
		{View: internal.View, Address: address, Source: netip.MustParseAddr("127.0.0.2")},
		{View: public.View, Address: address, Source: netip.MustParseAddr("127.0.0.1")},
	}
	cfg.DNSUpdateKeys = []DNSUpdateKey{{View: internal.View, Zone: internal.Name, Key: "dynamic-admin"}}
	instance := openInstance(t, cfg)
	change := func(rrsets ...RRsetChange) DraftChange { return DraftChange{Zone: internal, RRsets: rrsets} }
	web := func(ttl uint32, values ...string) DraftChange {
		return change(changeRRset("www", dns.TypeA, ttl, values...))
	}
	propose := func(t *testing.T, b *Instance, change DraftChange) *Draft {
		t.Helper()
		draft, err := b.ProposeDraft(t.Context(), change)
		if err != nil {
			t.Fatal(err)
		}
		return draft
	}
	live := func(t *testing.T) *MasterFile {
		t.Helper()
		master, err := instance.ReadDynamicPrimary(t.Context(), internal)
		if err != nil {
			t.Fatal(err)
		}
		return master
	}
	assertSet := func(t *testing.T, owner string, typ uint16, ttl uint32, want ...string) {
		t.Helper()
		set := masterSet(t, live(t), owner, typ)
		got := make([]string, 0, len(set.Records))
		for _, record := range set.Records {
			if record.RR.Header().Ttl != ttl {
				t.Fatalf("%s TTL = %d, want %d", owner, record.RR.Header().Ttl, ttl)
			}
			got = append(got, record.RData())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatalf("%s records = %v, want %v", owner, got, want)
		}
	}
	apply := func(t *testing.T, b *Instance, draft *Draft) *DraftDNSUpdateResult {
		t.Helper()
		applied, err := b.ActivateDraft(t.Context(), draft)
		if err != nil || applied.TransactionID != "" || applied.Activation != nil || applied.DNSUpdate == nil ||
			applied.DNSUpdate.Serial == nil || !applied.Validation.Passed() {
			t.Fatalf("dynamic activation = %+v, %v", applied, err)
		}
		return applied.DNSUpdate
	}

	masterPath := filepath.Join(cfg.WorkDir, "dynamic/internal.db")
	original, err := os.ReadFile(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("independent_views_require_a_view_local_key", func(t *testing.T) {
		config, err := os.ReadFile(cfg.MainConfig)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { writeFile(t, cfg.MainConfig, string(config)) })
		global := `include "dynamic/update.key";` + "\n" + strings.Replace(string(config), "    "+`include "dynamic/update.key";`+"\n", "", 1)
		writeFile(t, cfg.MainConfig, global)
		if _, err := instance.ProposeDraft(t.Context(), web(300, "192.0.2.99")); !errors.Is(err, ErrDynamicKeyScope) {
			t.Fatalf("shared TSIG selection = %v, want view scope error", err)
		}
	})
	t.Run("wrong_view_fails_even_with_same_name_and_initial_serial", func(t *testing.T) {
		wrongView := cfg
		wrongView.DNSTargets = slices.Clone(cfg.DNSTargets)
		wrongView.DNSTargets[0].Source = netip.MustParseAddr("127.0.0.3")
		other := openInstance(t, wrongView)
		if _, err := other.ProposeDraft(t.Context(), web(300, "192.0.2.99")); !errors.Is(err, ErrDynamicTransfer) {
			t.Fatalf("wrong view = %v, want signed transfer error", err)
		}
		assertDNSAddress(t, instance, public, "198.51.100.10")
	})

	t.Run("verified_atomic_batch_in_selected_view", func(t *testing.T) {
		draft := propose(t, instance, change(
			changeRRset("www", dns.TypeA, 900, "192.0.2.12", "192.0.2.13"),
			changeRRset("*.wild", dns.TypeA, 300, "192.0.2.43"),
			changeRRset("ns.child", dns.TypeA, 300, "192.0.2.81"),
			changeRRset("private", dns.TypeTXT, 300, `"sensitive-test-record"`),
			changeRRset("opaque", 65280, 300, `\# 2 AB09`),
		))
		preview := draft.Preview()
		if preview.RRsetDiff == nil || preview.Reconfigure || len(preview.Reload) != 0 || len(draft.CandidateFiles()) != 0 ||
			!strings.Contains(preview.RRsetDiff.Text, "192.0.2.12") ||
			strings.Contains(preview.RRsetDiff.Text, "sensitive-test-record") ||
			!strings.Contains(preview.RRsetDiff.Text, draftMasked) || *preview.Zones[0].ActiveSerial != 1 ||
			preview.Zones[0].ProposedSerial != nil {
			t.Fatalf("invalid dynamic preview: %+v", preview)
		}
		if validation, err := instance.ValidateDraft(t.Context(), draft); err != nil || !validation.Passed() {
			t.Fatalf("validate dynamic draft: %+v, %v", validation, err)
		}
		if serial := *apply(t, instance, draft).Serial; serial != 2 {
			t.Fatalf("BIND serial = %d, want 2", serial)
		}
		assertSet(t, "www.dynamic.test.", dns.TypeA, 900, "192.0.2.12", "192.0.2.13")
		assertSet(t, "*.wild.dynamic.test.", dns.TypeA, 300, "192.0.2.43")
		assertSet(t, "ns.child.dynamic.test.", dns.TypeA, 300, "192.0.2.81")
		assertSet(t, "opaque.dynamic.test.", 65280, 300, `\# 2 ab09`)
		assertDNSAddress(t, instance, public, "198.51.100.10")
		assertFileText(t, masterPath, string(original))
		if _, err := os.Stat(masterPath + ".jnl"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("concurrent_confirmation_refreshes_changed_rrset", func(t *testing.T) {
		first := propose(t, instance, web(900, "192.0.2.14"))
		stale := propose(t, instance, web(900, "192.0.2.15"))
		apply(t, instance, first)
		applied, err := instance.ActivateDraft(t.Context(), stale)
		if !errors.Is(err, ErrDraftConflict) || applied.ConflictDraft() == nil || applied.DNSUpdate != nil ||
			!strings.Contains(applied.Conflict.RRsetDiff.Text, "192.0.2.14") {
			t.Fatalf("competing draft = %+v, %v", applied, err)
		}
		assertSet(t, "www.dynamic.test.", dns.TypeA, 900, "192.0.2.14")
		apply(t, instance, applied.ConflictDraft())
		assertSet(t, "www.dynamic.test.", dns.TypeA, 900, "192.0.2.15")
	})

	t.Run("apex_ns_replacement_keeps_zone_serving", func(t *testing.T) {
		draft := propose(t, instance, change(
			changeRRset("@", dns.TypeNS, 420, "next"),
			changeRRset("next", dns.TypeA, 420, "192.0.2.55"),
		))
		apply(t, instance, draft)
		assertSet(t, "dynamic.test.", dns.TypeNS, 420, "next.dynamic.test.")
	})

	t.Run("signed_policy_refusal_is_atomic", func(t *testing.T) {
		draft := propose(t, instance, change(
			changeRRset("www", dns.TypeA, 300, "192.0.2.16"),
			changeRRset("denied", dns.TypeCAA, 300, `0 issue "ca.test"`),
		))
		applied, err := instance.ActivateDraft(t.Context(), draft)
		if !errors.Is(err, ErrDynamicRejected) || applied.DNSUpdate != nil {
			t.Fatalf("denied update = %+v, %v", applied, err)
		}
		assertSet(t, "www.dynamic.test.", dns.TypeA, 900, "192.0.2.15")
	})

	scan, err := instance.scanConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := scan.inventory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	target, err := instance.dynamicZone(scan, inventory, requireZone(t, inventory, internal))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("server_rejects_race_after_the_preflight", func(t *testing.T) {
		proxy := startDynamicUpdateProxy(t, cfg, target, false, func() error {
			return sendExternalTTLUpdate(t.Context(), target)
		})
		draft := propose(t, proxy, web(900, "192.0.2.17"))
		applied, err := proxy.ActivateDraft(t.Context(), draft)
		if !errors.Is(err, ErrDraftConflict) || applied.DNSUpdate != nil || applied.ConflictDraft() == nil ||
			!applied.Validation.Passed() {
			t.Fatalf("prerequisite rejection = %+v, %v", applied, err)
		}
		assertSet(t, "www.dynamic.test.", dns.TypeA, 121, "192.0.2.15")
	})

	t.Run("timeout_can_leave_an_unconfirmed_update", func(t *testing.T) {
		proxy := startDynamicUpdateProxy(t, cfg, target, true, nil)
		draft := propose(t, proxy, web(180, "192.0.2.18"))
		applied, err := proxy.ActivateDraft(t.Context(), draft)
		if !errors.Is(err, ErrDynamicUnconfirmed) || applied.DNSUpdate != nil ||
			applied.TransactionID != "" || applied.ConflictDraft() != nil {
			t.Fatalf("uncertain update = %+v, %v", applied, err)
		}
		assertSet(t, "www.dynamic.test.", dns.TypeA, 180, "192.0.2.18")
		assertFileText(t, masterPath, string(original))
	})
}

func sendExternalTTLUpdate(ctx context.Context, target dynamicZone) error {
	msg := new(dns.Msg).SetUpdate(target.zone.ID.Name)
	rr, err := dns.NewRR("www.dynamic.test. 121 IN A 192.0.2.15")
	if err != nil {
		return err
	}
	msg.RemoveRRset([]dns.RR{rr})
	msg.Insert([]dns.RR{rr})
	target.sign(msg)
	client := dns.Client{Net: "tcp", Dialer: target.dialer(), TsigSecret: target.secrets(), Timeout: dynamicExchangeTimeout}
	answer, _, err := client.ExchangeContext(ctx, msg, target.target.Address.String())
	if err != nil {
		return err
	}
	if !target.updateReply(msg, answer) || answer.Rcode != dns.RcodeSuccess {
		return errors.New("fixture updater did not receive a signed success")
	}
	return nil
}

// The proxy forwards the original DNS frames, preserving BIND's TSIG
// verification. It can inject a competing update or drop the reply and the
// subsequent verification reads after BIND has committed the original update.
func startDynamicUpdateProxy(t *testing.T, cfg Config, target dynamicZone, drop bool, compete func() error) *Instance {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	var updates atomic.Int32
	workers.Go(func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				return
			}
			workers.Go(func() {
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				_ = conn.SetDeadline(time.Now().Add(2 * dynamicSnapshotTimeout))
				frontend := &dns.Conn{Conn: conn}
				request, err := frontend.ReadMsgHeader(nil)
				if err != nil {
					return
				}
				var header dns.Msg
				if header.Unpack(request) != nil {
					return
				}
				update := header.Opcode == dns.OpcodeUpdate
				if update {
					if updates.Add(1) != 1 {
						t.Error("DNS UPDATE was sent again")
						return
					}
					if compete != nil {
						if err := compete(); err != nil {
							t.Errorf("competing fixture update: %v", err)
							return
						}
					}
				} else if drop && updates.Load() != 0 {
					_, _ = frontend.ReadMsgHeader(nil)
					return
				}
				backendConn, err := target.dialer().DialContext(ctx, "tcp", target.target.Address.String())
				if err != nil {
					return
				}
				defer backendConn.Close()
				_ = backendConn.SetDeadline(time.Now().Add(dynamicSnapshotTimeout))
				backend := &dns.Conn{Conn: backendConn}
				if _, err := backend.Write(request); err != nil {
					return
				}
				soas := 0
				for {
					response, err := backend.ReadMsgHeader(nil)
					if err != nil {
						return
					}
					var reply dns.Msg
					if reply.Unpack(response) != nil {
						return
					}
					if update && drop {
						_, _ = frontend.ReadMsgHeader(nil)
						return
					}
					if _, err := frontend.Write(response); err != nil {
						return
					}
					for _, record := range reply.Answer {
						if record.Header().Rrtype == dns.TypeSOA {
							soas++
						}
					}
					if update || soas == 2 || reply.Rcode != dns.RcodeSuccess {
						return
					}
				}
			})
		}
	})
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		workers.Wait()
		if updates.Load() != 1 {
			t.Errorf("proxy received %d UPDATE messages, want 1", updates.Load())
		}
	})
	cfg.DNSTargets = slices.Clone(cfg.DNSTargets)
	cfg.DNSTargets[0].Address = listener.Addr().(*net.TCPAddr).AddrPort()
	return openInstance(t, cfg)
}
