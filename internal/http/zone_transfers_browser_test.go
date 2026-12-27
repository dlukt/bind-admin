//go:build bindbrowser

package http

import (
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/miekg/dns"
)

const replicaZone = "replica.test."

func TestSecondaryZoneTransfersBrowser(t *testing.T) {
	if os.Getenv("BIND_SECONDARY_TEST") == "" {
		t.Skip("run with the isolated Primary and Secondary instances through make test-bind-secondary")
	}
	primaryDir, secondaryDir := t.TempDir(), t.TempDir()
	primary := newTransferFixture(t, primaryDir, 19541, `
options {
	directory ".";
	listen-on port 15471 { 127.0.0.1; };
	listen-on-v6 { none; };
	recursion no;
	dnssec-validation no;
	notify no;
	pid-file "named.pid";
	session-keyfile none;
};
view "inside test" {
	match-clients { 127.0.0.2; };
	zone "replica.test" {
		type primary;
		file "zones/inside.db";
		notify yes;
		allow-transfer { 127.0.0.0/8; };
	};
};
view "outside" {
	match-clients { any; };
	zone "replica.test" {
		type primary;
		file "zones/outside.db";
		allow-transfer { 127.0.0.0/8; };
	};
};
`)
	writeTransferZone(t, primaryDir, "inside.db", 10, "192.0.2.10")
	writeTransferZone(t, primaryDir, "outside.db", 90, "198.51.100.90")
	startTransferNamed(t, primary, primaryDir)
	secondary := newTransferFixture(t, secondaryDir, 19542, `
options {
	directory ".";
	listen-on port 15472 { 127.0.0.1; };
	listen-on-v6 { none; };
	recursion no;
	dnssec-validation no;
	notify primary-only;
	pid-file "named.pid";
	session-keyfile none;
};
view "inside test" {
	match-clients { 127.0.0.2; };
	transfer-source 127.0.0.2;
	// Preserve this view comment.
};
view "outside" {
	match-clients { any; };
	zone "replica.test" {
		type secondary;
		primaries { 127.0.0.1 port 15471; };
		masterfile-format text;
		file "zones/outside.db";
	};
};
`)
	instance := startTransferNamed(t, secondary, secondaryDir)
	t.Logf("BIND version: %s", transferTool(t, "", secondary.Tools.Named, "-v"))
	waitSecondaryDNS(t, "127.0.0.1", 90, "198.51.100.90")

	store := openTestAccounts(t)
	server := httptest.NewUnstartedServer(nil)
	var err error
	server.Config.Handler, err = NewHandler(Config{BaseURL: "http://" + server.Listener.Addr().String(), BIND: instance}, store, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Start()
	defer server.Close()

	chrome := startZoneBrowser(t, server.URL)
	id := bind.ZoneID{View: "inside test", Class: "IN", Name: replicaZone}
	detail := zoneDetailPath(id, "secondary")
	chrome.goTo("/zones")
	chrome.signIn("admin@example.com")
	chrome.goTo("/zones")
	chrome.click("a[href='" + layouts.SecondaryCreatePath + "']")
	chrome.wait(`document.readyState === 'complete' && !!document.querySelector('#secondary-primaries')`)
	chrome.fill(map[string]string{
		"#zone-form-name": replicaZone, "#zone-form-view": "inside test/IN",
		"#secondary-primaries": "127.0.0.1:15470", "#secondary-master-file": "inside.raw",
	})
	chrome.submit("preview")
	chrome.wait(`(() => {
		const preview = document.querySelector('#bind-draft-preview');
		return preview?.querySelector('#draft-confirm-title') && preview.textContent.includes('type secondary;')
			&& preview.textContent.includes('127.0.0.1 port 15470;') && preview.textContent.includes('named-checkconf -z');
	})()`)
	chrome.submit("activate")
	chrome.activeResult()
	chrome.click("#bind-draft-preview a[href*='/zones/detail']")
	chrome.wait(`document.querySelector('#bind-zone-live-title')?.parentElement.textContent.includes('yet to load a copy')
		&& !!document.querySelector('form[action="/zones/transfer/refresh"]')`)

	conf, err := os.ReadFile(secondary.MainConfig)
	if err != nil {
		t.Fatal(err)
	}
	withComment := strings.Replace(string(conf), "port 15470;", "port 15470 /* keep the primary comment */ ;", 1)
	if withComment == string(conf) {
		t.Fatal("the fixture primary list was not installed")
	}
	if err := os.WriteFile(secondary.MainConfig, []byte(withComment), 0o600); err != nil {
		t.Fatal(err)
	}
	chrome.click("a[href*='" + layouts.SecondaryEditPath + "']")
	chrome.wait(`document.readyState === 'complete' && document.querySelector('#secondary-primaries')?.value === '127.0.0.1:15470'`)
	chrome.fill(map[string]string{"#secondary-primaries": "127.0.0.1:15471"})
	chrome.submit("preview")
	chrome.wait(`!!document.querySelector('#draft-confirm-title') && document.querySelector('#bind-draft-preview').textContent.includes('127.0.0.1 port 15471')`)
	chrome.submit("activate")
	chrome.activeResult()
	chrome.click("#bind-draft-preview a[href*='/zones/detail']")
	chrome.wait(`!!document.querySelector('form[action="/zones/transfer/refresh"]')`)
	browserTransfer(chrome, "refresh", "BIND accepted the refresh request.")
	waitSecondaryDNS(t, "127.0.0.2", 10, "192.0.2.10")
	waitSecondaryDNS(t, "127.0.0.1", 90, "198.51.100.90")
	// The served answer verifies the active copy. Ask BIND to flush its
	// deferred disk write before checking the local raw snapshot.
	transferRNDC(t, secondary, "sync", replicaZone, "IN", `"inside test"`)
	chrome.goTo(detail)
	chrome.wait(`document.querySelector('.bind-rrset-table')?.textContent.includes('192.0.2.10')
		&& /SOA serial of the file copy\s+10/.test(document.querySelector('#bind-zone-status').textContent)
		&& !document.querySelector('#zone-rrset-selection, form[action="/zones/transfer/notify"]')`)

	writeTransferZone(t, primaryDir, "inside.db", 11, "192.0.2.11")
	writeTransferZone(t, primaryDir, "outside.db", 91, "198.51.100.91")
	transferRNDC(t, primary, "reload", replicaZone, "IN", `"inside test"`)
	transferRNDC(t, primary, "reload", replicaZone, "IN", "outside")
	browserTransfer(chrome, "refresh", "BIND accepted the refresh request.")
	waitSecondaryDNS(t, "127.0.0.2", 11, "192.0.2.11")
	waitSecondaryDNS(t, "127.0.0.1", 90, "198.51.100.90")
	chrome.goTo(detail)
	chrome.wait(`/Loaded SOA serial\s*11/.test(document.querySelector('#bind-zone-live-title')?.parentElement.textContent)
		&& /Transferred SOA serial\s+11/.test(document.querySelector('#bind-zone-events-title')?.parentElement.textContent)`)

	// A forced transfer must replace data even if the primary's serial
	// remains equal. The identically named zone in the other view stays put.
	writeTransferZone(t, primaryDir, "inside.db", 11, "192.0.2.12")
	transferRNDC(t, primary, "reload", replicaZone, "IN", `"inside test"`)
	browserTransfer(chrome, "retransfer", "BIND accepted the retransfer request.")
	waitSecondaryDNS(t, "127.0.0.2", 11, "192.0.2.12")
	waitSecondaryDNS(t, "127.0.0.1", 90, "198.51.100.90")

	outside := bind.ZoneID{View: "outside", Class: "IN", Name: replicaZone}
	chrome.goTo(zoneDetailPath(outside, "secondary"))
	chrome.wait(`document.querySelector('.bind-rrset-table')?.textContent.includes('198.51.100.90')
		&& /Loaded SOA serial\s*90/.test(document.querySelector('#bind-zone-live-title')?.parentElement.textContent)
		&& /Transferred SOA serial\s+90/.test(document.querySelector('#bind-zone-events-title')?.parentElement.textContent)`)
	conf, err = os.ReadFile(secondary.MainConfig)
	if err != nil || !strings.Contains(string(conf), "// Preserve this view comment.\n") ||
		!strings.Contains(string(conf), "/* keep the primary comment */") ||
		!strings.Contains(string(conf), "primaries { 127.0.0.1 port 15471; };") {
		t.Fatalf("secondary changes disturbed neighboring configuration: %v", err)
	}

	// Exercise the eligible Primary command against the real control channel.
	primaryInstance := openBindTestInstance(t, primary)
	if got, err := primaryInstance.ControlZoneTransfer(t.Context(), id, "primary", bind.NotifyZone); err != nil || got != id {
		t.Fatalf("notify returned %v, %v", got, err)
	}
	if _, err := primaryInstance.ControlZoneTransfer(t.Context(), outside, "primary", bind.NotifyZone); err != bind.ErrTransferIneligible {
		t.Fatalf("notify on the disabled view returned %v", err)
	}
}

func browserTransfer(chrome *zoneBrowser, action, notice string) {
	chrome.t.Helper()
	selector := fmt.Sprintf(`form[action="%s%s"]`, layouts.ZoneTransferPath, action)
	chrome.eval(fmt.Sprintf(`document.querySelector(%q).closest('details').querySelector('summary').click()`, selector))
	chrome.click(selector + " button")
	chrome.wait(fmt.Sprintf(`document.readyState === 'complete' && document.querySelector('main')?.textContent.includes(%q)`, notice))
}

func newTransferFixture(t *testing.T, dir string, controlPort uint16, config string) bind.Config {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, "zones"), 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "rndc.key")
	transferTool(t, dir, "rndc-confgen", "-a", "-c", key, "-k", "transfer-test")
	base := bind.DebianConfig()
	base.MainConfig = filepath.Join(dir, "named.conf")
	header := fmt.Sprintf(`include "rndc.key";
controls { inet 127.0.0.1 port %d allow { 127.0.0.1; } keys { "transfer-test"; }; };
`, controlPort)
	if err := os.WriteFile(base.MainConfig, []byte(header+config), 0o600); err != nil {
		t.Fatal(err)
	}
	base.WorkDir = dir
	base.ManagedZonesDir = filepath.Join(dir, "zones")
	base.StatusLog = filepath.Join(dir, "named.log")
	base.ReadRoots, base.WriteRoots = []string{dir}, []string{dir}
	base.StateDir = t.TempDir()
	if err := os.Chmod(base.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	base.RNDC.ConfigFile, base.RNDC.KeyFile = "", key
	base.RNDC.Server, base.RNDC.Port = "127.0.0.1", controlPort
	for name, tool := range map[string]*string{
		"named": &base.Tools.Named, "named-checkconf": &base.Tools.CheckConf,
		"named-checkzone": &base.Tools.CheckZone, "rndc": &base.Tools.RNDC,
	} {
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		*tool = path
	}
	return base
}

func startTransferNamed(t *testing.T, cfg bind.Config, dir string) *bind.Instance {
	t.Helper()
	transferTool(t, dir, cfg.Tools.CheckConf, cfg.MainConfig)
	log, err := os.Create(cfg.StatusLog)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), cfg.Tools.Named, "-g", "-n", "1", "-c", cfg.MainConfig)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, log, log
	err = cmd.Start()
	_ = log.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			data, _ := os.ReadFile(cfg.StatusLog)
			lines := strings.Split(string(data), "\n")
			t.Logf("BIND log (%s):\n%s", dir, strings.Join(lines[max(0, len(lines)-24):], "\n"))
		}
	})
	instance := openBindTestInstance(t, cfg)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if _, err := instance.ServiceStatus(t.Context()); err == nil {
			return instance
		}
	}
	t.Fatal("BIND did not start its control channel")
	return nil
}

func transferTool(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: %v\n%s", name, err, out)
	}
	return string(out)
}

func transferRNDC(t *testing.T, cfg bind.Config, args ...string) {
	t.Helper()
	options := []string{"-k", cfg.RNDC.KeyFile, "-s", cfg.RNDC.Server, "-p", fmt.Sprint(cfg.RNDC.Port)}
	transferTool(t, cfg.WorkDir, cfg.Tools.RNDC, append(options, args...)...)
}

func writeTransferZone(t *testing.T, dir, file string, serial int, address string) {
	t.Helper()
	data := fmt.Sprintf(`$TTL 300
@ IN SOA ns.replica.test. hostmaster.replica.test. %d 3600 60 86400 300
@ IN NS ns.replica.test.
ns IN A 192.0.2.53
www IN A %s
`, serial, address)
	path := filepath.Join(dir, "zones", file)
	stage := path + ".tmp"
	if err := os.WriteFile(stage, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(stage, path); err != nil {
		t.Fatal(err)
	}
}

func waitSecondaryDNS(t *testing.T, source string, serial uint32, address string) {
	t.Helper()
	client := &dns.Client{Timeout: time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}}}
	assert := func(name string, qtype uint16, expected string) bool {
		query := new(dns.Msg).SetQuestion(name, qtype)
		query.RecursionDesired = false
		answer, _, err := client.ExchangeContext(t.Context(), query, "127.0.0.1:15472")
		return err == nil && answer.Authoritative && len(answer.Answer) == 1 && strings.Contains(answer.Answer[0].String(), expected)
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if assert(replicaZone, dns.TypeSOA, fmt.Sprintf(" %d ", serial)) && assert("www."+replicaZone, dns.TypeA, address) {
			return
		}
	}
	t.Fatalf("secondary did not serve SOA serial %d and %s to %s", serial, address, source)
}
