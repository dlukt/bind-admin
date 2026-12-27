package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
)

const bindTestSecret = "sensitive-BIND-fixture-value"

type bindTestFixture struct {
	instance *bind.Instance
	config   bind.Config
	dir      string
}

func openBindTestFixture(t *testing.T) bindTestFixture {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cfg := bind.DebianConfig()
	cfg.MainConfig = write("named.conf", `include "settings.conf";
include "views.conf";
key "rndc" { algorithm hmac-sha256; secret "`+bindTestSecret+`"; };
`)
	write("settings.conf", `options {
  directory ".";
  recursion no;
  listen-on { 127.0.0.1; };
  allow-transfer { none; };
};
`)
	write("views.conf", `view "internal" { include "internal-zones.conf"; };
view "private-public" {
  zone "example.test" { type primary; file "public.db"; };
  zone "hidden.test" { type forward; forwarders { 192.0.2.1; }; };
};
view "shared" { zone "example.test" { in-view "internal"; }; };
`)
	write("internal-zones.conf", `zone "example.test" { type primary; file "internal.db"; };`+"\n")
	write("internal.db", "")
	write("public.db", "")
	serial := write("serial", "2402\n")
	cfg.StatusLog = write("named.log", `2026-12-26T14:00:00Z zoneload: error: zone example.test/IN/internal: loading from master file `+bindTestSecret+` failed: file not found
2026-12-26T14:00:00Z zoneload: error: zone example.test/IN/internal: not loaded due to errors.
2026-12-26T14:01:00Z xfer-in: info: zone example.test/IN/internal: transferred serial 2000: TSIG '`+bindTestSecret+`'
2026-12-26T14:02:00Z zoneload: error: zone example.test/IN/private-public: loading from master file `+bindTestSecret+` failed: permission denied
2026-12-26T14:03:00Z zoneload: error: zone hidden.test/IN/private-public: not loaded due to errors.
`)
	cfg.WorkDir, cfg.ManagedZonesDir = dir, dir
	cfg.StateDir = filepath.Join(dir, "state")
	if err := os.Mkdir(cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg.ReadRoots, cfg.WriteRoots = []string{dir}, []string{dir}
	cfg.Tools.Named = write("named", "#!/bin/sh\nprintf 'BIND 9.20.32 (Stable Release)\\n'\n")
	cfg.Tools.CheckConf = write("named-checkconf", "#!/bin/sh\nexit 0\n")
	cfg.Tools.CheckZone = write("named-checkzone", "#!/bin/sh\nexit 0\n")
	cfg.Tools.RNDC = write("rndc", `#!/bin/sh
set -eu
case "$*" in
status)
  printf '%s\n' 'number of zones: 2 (0 automatic)' 'xfers running: 0' 'xfers deferred: 1' 'xfers first refresh: 2' 'server is up and running' ;;
'zonestatus example.test. IN internal')
  printf '%s\n' 'name: example.test.' 'type: primary' 'serial: 1301' 'secure: no' ;;
'zonestatus example.test. IN private-public')
  printf '%s\n' 'name: example.test.' 'type: primary' 'last loaded: Sat, 26 Dec 2026 14:01:00 GMT' 'secure: yes' 'inline signing: yes' 'signed serial: 3402' 'key maintenance: automatic'
  printf 'serial: %s\n' "$(/bin/cat '`+serial+`')" ;;
*) printf 'invalid invocation `+bindTestSecret+`\n' >&2; exit 1 ;;
esac
`)
	return bindTestFixture{instance: openBindTestInstance(t, cfg), config: cfg, dir: dir}
}

func openBindTestInstance(t *testing.T, cfg bind.Config) *bind.Instance {
	t.Helper()
	instance, err := bind.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	return instance
}

func bindTestHandler(t *testing.T, fixture bindTestFixture) http.Handler {
	t.Helper()
	settings := filepath.Join(fixture.dir, "settings.conf")
	encoded, err := json.Marshal(map[string][]access.Object{
		"reader-id": {
			{Kind: access.Configuration, ID: settings},
			{Kind: access.Zones, ID: "internal/IN/example.test."},
		},
		"other-reader-id": {
			{Kind: access.Configuration},
			{Kind: access.Zones},
			{Kind: access.Zones, ID: "shared/IN/example.test."},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := access.ParseGrants(string(encoded))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Config{BaseURL: "http://127.0.0.1:8080", ReadGrants: grants, BIND: fixture.instance}, sampleSessions, discardEvents, nil)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func bindTestGET(h http.Handler, path, session string, enhanced bool) *httptest.ResponseRecorder {
	req := fixtureRequest(http.MethodGet, path, nil)
	if session != "" {
		addFixtureSession(req, session)
	}
	if enhanced {
		req.Header.Set(datastar.RequestHeader, "true")
	}
	return send(h, req)
}

func assertBindResponse(t *testing.T, rec *httptest.ResponseRecorder, status int, visible, hidden []string) {
	t.Helper()
	if rec.Code != status {
		t.Fatalf("status = %d, want %d", rec.Code, status)
	}
	body := rec.Body.String()
	for _, text := range visible {
		if !strings.Contains(body, text) {
			t.Errorf("missing %q", text)
		}
	}
	for _, text := range append([]string{bindTestSecret}, hidden...) {
		if strings.Contains(body, text) {
			t.Errorf("unexpected %q", text)
		}
	}
}

func TestReadOnlyBINDPages(t *testing.T) {
	fixture := openBindTestFixture(t)
	h := bindTestHandler(t, fixture)
	includes := []string{"Include graph", "views.conf:1:19", "internal-zones.conf"}
	assertBindResponse(t, bindTestGET(h, "/configuration", adminToken, false), 200, includes, nil)
	assertBindResponse(t, bindTestGET(h, "/configuration?kind=includes&q=internal-zones", adminToken, false), 200, includes, []string{"Main configuration", "<code>recursion</code>"})
	assertBindResponse(t, bindTestGET(h, "/configuration", readerToken, false), 200,
		[]string{"settings.conf:3:3", "<code>recursion</code>", "<code>no</code>"}, []string{"named.conf", "views.conf", "private-public", "internal-zones.conf"})
	assertBindResponse(t, bindTestGET(h, "/configuration", "other-reader", false), 200,
		[]string{"No matching configuration entries."}, []string{"settings.conf", "views.conf", "named.conf"})

	assertBindResponse(t, bindTestGET(h, "/zones?type=primary&view=internal&q=EXAMPLE", adminToken, false), 200,
		[]string{"matching zone", "type=primary&amp;view=internal", "<code>example.test.</code>"}, []string{"<code>hidden.test.</code>", "<td><code>private-public</code>"})
	assertBindResponse(t, bindTestGET(h, "/zones", readerToken, false), 200,
		[]string{"<code>example.test.</code>", "<td><code>internal</code>"}, []string{"private-public", "hidden.test.", "<td><code>shared</code>"})

	path := "/zones/detail?name=example.test.&class=IN&type=primary&view="
	assertBindResponse(t, bindTestGET(h, path+"private-public", adminToken, false), 200,
		[]string{"Unsigned SOA serial", "Signed SOA serial", "2402", "3402", "DNSSEC signed", "Inline signing", "Automatic", "public.db", "2026-12-26 14:01:00 UTC", "BIND could not access the master file."},
		[]string{"1301"})
	assertBindResponse(t, bindTestGET(h, path+"internal", readerToken, false), 200,
		[]string{"1301", "2000", "internal.db", "The master file is missing"}, []string{"2402", "private-public", "internal-zones.conf", "views.conf"})
	assertBindResponse(t, bindTestGET(h, path+"private-public", readerToken, false), 403,
		[]string{"permission"}, []string{"2402", "private-public", "1301"})

	shared := "/zones/detail?name=example.test.&class=IN&type=in-view&view=shared"
	assertBindResponse(t, bindTestGET(h, shared, adminToken, false), 200, []string{"1301", "Zone data comes from view"}, []string{"2402"})
	assertBindResponse(t, bindTestGET(h, shared, "other-reader", false), 200, []string{"Access to the source view"}, []string{"1301", "internal"})

	assertBindResponse(t, bindTestGET(h, "/operations", readerToken, false), 200,
		[]string{"9.20.32", "Running", "Awaiting first refresh", "Recent zone load errors", "The master file is missing"},
		[]string{"private-public", "hidden.test.", "permission denied"})

	patch := bindTestGET(h, "/zones?view=internal&q=+example+", readerToken, true)
	assertBindResponse(t, patch, 200,
		[]string{"event: datastar-patch-elements", "selector #bind-zone-results", "event: datastar-patch-signals", `/zones?q=example\u0026view=internal`},
		[]string{"<!doctype", "private-public", "hidden.test."})
	if patch.Result().Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("BIND patch cache policy = %q", patch.Result().Header.Get("Cache-Control"))
	}
	assertBindResponse(t, bindTestGET(h, path+"private-public", readerToken, true), 403, nil, []string{"datastar-patch", "2402"})
	assertBindResponse(t, bindTestGET(h, path+"private-public", "", true), 401, nil, []string{"datastar-patch", "2402"})
}

func TestReadOnlyBINDSplitSourceGrants(t *testing.T) {
	fixture := openBindTestFixture(t)
	h := bindTestHandler(t, fixture)
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixture.dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("option value", func(t *testing.T) {
		write("named.conf", `include "settings.conf"; no; };`)
		write("settings.conf", "options { recursion")
		const path = "/configuration?kind=directives"
		assertBindResponse(t, bindTestGET(h, path, adminToken, false), 200,
			[]string{"settings.conf:1:11", "<code>no</code>"}, nil)
		assertBindResponse(t, bindTestGET(h, path, readerToken, false), 200,
			[]string{"settings.conf:1:11", "<code>recursion</code>"}, []string{"<code>no</code>"})
	})

	t.Run("view name", func(t *testing.T) {
		write("named.conf", `include "settings.conf"; "private-view" {};`)
		write("settings.conf", "view")
		const path = "/configuration?kind=views"
		assertBindResponse(t, bindTestGET(h, path, adminToken, false), 200,
			[]string{"settings.conf:1:1", "<code>private-view</code>"}, nil)
		assertBindResponse(t, bindTestGET(h, path, readerToken, false), 200,
			[]string{"No matching configuration entries."}, []string{"private-view"})
	})

	t.Run("include name", func(t *testing.T) {
		write("named.conf", `include "settings.conf"; "private-alias.conf"; "views.conf";`)
		write("settings.conf", "include")
		if err := os.Symlink("settings.conf", filepath.Join(fixture.dir, "private-alias.conf")); err != nil {
			t.Fatal(err)
		}
		const path = "/configuration?kind=includes&q=private-alias"
		assertBindResponse(t, bindTestGET(h, path, adminToken, false), 200,
			[]string{"settings.conf:1:1"}, nil)
		assertBindResponse(t, bindTestGET(h, path, readerToken, false), 200,
			[]string{"No matching configuration entries."}, []string{"settings.conf:1:1"})
	})
}

func TestReadOnlyBINDUnavailable(t *testing.T) {
	fixture := openBindTestFixture(t)
	cfg := fixture.config
	cfg.Tools.Named = filepath.Join(fixture.dir, "missing-named")
	cfg.RNDC.ConfigFile = filepath.Join(fixture.dir, "missing-credentials")
	cfg.StatusLog = filepath.Join(t.TempDir(), "outside.log")
	fixture.instance = openBindTestInstance(t, cfg)
	h := bindTestHandler(t, fixture)
	assertBindResponse(t, bindTestGET(h, "/operations", adminToken, false), 200,
		[]string{"did not report its version", "A required file, directory, or executable is missing", "outside the configured BIND read roots"},
		[]string{"outside.log", "missing-credentials"})
	broken := filepath.Join(fixture.dir, "views.conf")
	if err := os.WriteFile(broken, []byte("# malformed declaration\n   view \"secret\" {\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertBindResponse(t, bindTestGET(h, "/configuration", adminToken, false), 200,
		[]string{"syntax or declaration error", "views.conf:2:18"}, []string{"secret"})
	assertBindResponse(t, bindTestGET(h, "/configuration", readerToken, false), 200,
		[]string{"syntax or declaration error"}, []string{"views.conf", "secret"})
}
