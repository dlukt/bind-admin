package http

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func TestOperationalObservationsRequireInstanceReadRights(t *testing.T) {
	fixture := openBindTestFixture(t)
	h := bindTestHandler(t, fixture)
	var requests atomic.Int32
	stats := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"json-stats-version":"1.8",
			"boot-time":"2026-12-26T12:00:00Z",
			"current-time":"2026-12-26T15:00:00Z",
			"opcodes":{"QUERY":763491,"private-counter":813924},
			"views":{"private-statistics-view":{"key":"`+bindTestSecret+`"}}
		}`)
	}))
	defer stats.Close()
	endpoint := netip.MustParseAddrPort(stats.Listener.Addr().String())
	appendOperationsTestFile(t, fixture.config.MainConfig, fmt.Sprintf(`
logging {
	channel loads { file "zone<&>.log"; };
	channel missing { file "missing.log"; };
};
statistics-channels { inet 127.0.0.1 port %d; };
`, endpoint.Port()))
	writeOperationsTestFile(t, filepath.Join(fixture.dir, "zone<&>.log"),
		"2026-12-26T15:00:00Z zone example.test/IN/private-public: loaded serial 867531\n"+
			"2026-12-26T15:00:00Z zone example.test/IN/private-public: loading from master file /private-data/hidden.txt failed: syntax error\n"+
			"arbitrary diagnostic <em id=log-marker>markup</em>\n")

	want := []string{
		"BIND logs", "BIND statistics", "zone&lt;&amp;&gt;.log", "BIND loaded the zone.",
		"867531", "763491", "QUERY", "The configured log file is missing.",
	}
	hidden := []string{"private-statistics-view", "private-counter", "813924", "log-marker", "/private-data/hidden.txt", fixture.dir}
	admin := bindTestGET(h, layouts.OperationsPath, adminToken, false)
	assertBindResponse(t, admin, http.StatusOK, want, hidden)
	if !strings.Contains(admin.Header().Get("Content-Security-Policy"), "nonce-") {
		t.Fatal("operations document is missing the nonce CSP")
	}
	patch := bindTestGET(h, layouts.OperationsPath, adminToken, true)
	assertBindResponse(t, patch, http.StatusOK, append(want, "selector #bind-service-status"), append(hidden, "<script", "<!doctype"))
	for _, response := range []*httptest.ResponseRecorder{admin, patch} {
		if response.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("operations cache policy = %q", response.Header().Get("Cache-Control"))
		}
	}
	for _, enhanced := range []bool{false, true} {
		for _, session := range []string{readerToken, "other-reader"} {
			assertBindResponse(t, bindTestGET(h, layouts.OperationsPath, session, enhanced), http.StatusOK,
				[]string{"BIND service", "Recent zone load errors"}, append(want, hidden...))
		}
	}
	if requests.Load() != 2 {
		t.Fatalf("statistics channel received %d requests, want the two administrator requests", requests.Load())
	}
	assertBindResponse(t, bindTestGET(h, layouts.OperationsPath, "", true), http.StatusUnauthorized, nil, want)
	assertBindResponse(t, bindTestGET(h, layouts.OperationsPath, "", false), http.StatusSeeOther, nil, want)
}

func TestOperationalObservationsReportMissingAndUnreachableSources(t *testing.T) {
	fixture := openBindTestFixture(t)
	fixture.config.StatusLog = ""
	fixture.instance = openBindTestInstance(t, fixture.config)
	h := bindTestHandler(t, fixture)
	assertBindResponse(t, bindTestGET(h, layouts.OperationsPath, adminToken, false), http.StatusOK,
		[]string{"Configure a BIND file channel", "Configure a statistics channel that accepts a local loopback connection."}, nil)

	closed := httptest.NewServer(http.NotFoundHandler())
	endpoint := netip.MustParseAddrPort(closed.Listener.Addr().String())
	closed.Close()
	appendOperationsTestFile(t, fixture.config.MainConfig, fmt.Sprintf(`
logging { channel absent { file "missing.log"; }; };
statistics-channels { inet 127.0.0.1 port %d; };
`, endpoint.Port()))
	request := fixtureRequest(http.MethodGet, layouts.OperationsPath, nil)
	addFixtureSession(request, adminToken)
	request.Header.Set("Accept-Language", "de")
	response := send(h, request)
	assertBindResponse(t, response, http.StatusOK, []string{
		"BIND-Protokolle", "Die konfigurierte Protokolldatei fehlt.",
		"BIND-Statistiken", "Der BIND-Statistikkanal ist nicht erreichbar.", endpoint.String(),
	}, []string{"connection refused", fixture.dir})
	if response.Header().Get("Content-Language") != "de" {
		t.Fatalf("operations language = %q", response.Header().Get("Content-Language"))
	}
}

func TestOverviewRefreshShowsLatestLoadErrorForGrantedZone(t *testing.T) {
	fixture := openBindTestFixture(t)
	h := bindTestHandler(t, fixture)
	assertBindResponse(t, bindTestGET(h, "/", readerToken, false), http.StatusOK,
		[]string{"Recent zone load errors", "The master file is missing", "2026-12-26T14:00:00Z"}, []string{"private-public", "hidden.test."})
	appendOperationsTestFile(t, fixture.config.StatusLog,
		"2026-12-26T15:32:03Z zoneload: error: zone example.test/IN/internal: loading from master file "+bindTestSecret+" failed: syntax error\n"+
			"2026-12-26T15:32:03Z zoneload: error: zone example.test/IN/internal: not loaded due to errors.\n")
	assertBindResponse(t, bindTestGET(h, "/", readerToken, true), http.StatusOK,
		[]string{"selector #bind-service-status", "BIND reported a syntax error in the zone data.", "2026-12-26T15:32:03Z"},
		[]string{"The master file is missing", "2026-12-26T14:00:00Z", "private-public", "hidden.test.", "bind-operation-statistics"})
}

func writeOperationsTestFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendOperationsTestFile(t *testing.T, path, text string) {
	t.Helper()
	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeOperationsTestFile(t, path, string(current)+text)
}
