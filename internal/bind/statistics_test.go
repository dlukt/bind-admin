package bind

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const statisticsFixtureJSON = `{
	"json-stats-version": "1.8",
	"boot-time": "2026-12-26T12:00:00.000Z",
	"current-time": "2026-12-26T14:00:00.000Z",
	"views": {"private-view": {"ignored": "private-value"}},
	"opcodes": {"QUERY": 7, "private-counter": 99},
	"nsstats": {"Response": 18446744073709551615, "QrySuccess": 4}
}`

func TestStatisticsChannelJSONAndXML(t *testing.T) {
	t.Run("JSON", func(t *testing.T) {
		instance, endpoint := configuredStatisticsTest(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.RequestURI() != "/json/v1/server" {
				t.Errorf("unexpected statistics request %s %s", r.Method, r.URL)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_, _ = io.WriteString(w, statisticsFixtureJSON)
		})
		stats, err := instance.ReadServerStatistics(t.Context())
		if err != nil || stats.Endpoint != endpoint || stats.Started.IsZero() || stats.Collected.IsZero() ||
			len(stats.Groups) != 2 || stats.Groups[0].Name != "opcodes" || stats.Groups[1].Name != "nsstats" ||
			!slices.Equal(stats.Groups[0].Counters, []StatisticCounter{{Name: "QUERY", Value: 7}}) ||
			!slices.Equal(stats.Groups[1].Counters, []StatisticCounter{{Name: "Response", Value: ^uint64(0)}, {Name: "QrySuccess", Value: 4}}) {
			t.Fatalf("JSON statistics = %+v, %v", stats, err)
		}
	})

	t.Run("XML-only channel", func(t *testing.T) {
		var calls atomic.Int32
		instance, endpoint := configuredStatisticsTest(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			switch r.URL.RequestURI() {
			case "/json/v1/server":
				http.NotFound(w, r)
			case "/xml/v3/server":
				w.Header().Set("Content-Type", "text/xml")
				_, _ = io.WriteString(w, `<?xml version="1.0"?>
<statistics version="3.14">
  <server>
    <boot-time>2026-12-26T12:00:00.000Z</boot-time>
    <current-time>2026-12-26T14:00:00.000Z</current-time>
    <counters type="opcode">
      <counter name="QUERY">15</counter>
      <counter name="UPDATE">0</counter>
      <counter name="private-name">27</counter>
    </counters>
    <counters type="rcode"><counter name="NXDOMAIN">6</counter></counters>
  </server>
  <views><view name="private-view"/></views>
</statistics>`)
			default:
				t.Errorf("unexpected statistics request %s", r.URL)
				w.WriteHeader(http.StatusBadRequest)
			}
		})
		stats, err := instance.ReadServerStatistics(t.Context())
		if err != nil || stats.Endpoint != endpoint || calls.Load() != 2 ||
			len(stats.Groups) != 2 || stats.Groups[0].Name != "opcodes" || stats.Groups[1].Name != "rcodes" ||
			!slices.Equal(stats.Groups[0].Counters, []StatisticCounter{{Name: "QUERY", Value: 15}}) ||
			!slices.Equal(stats.Groups[1].Counters, []StatisticCounter{{Name: "NXDOMAIN", Value: 6}}) {
			t.Fatalf("XML statistics = %+v, %v, requests = %d", stats, err, calls.Load())
		}
	})
}

func TestStatisticsChannelFailureLimits(t *testing.T) {
	t.Run("oversized response with no advertised length", func(t *testing.T) {
		instance, _ := configuredStatisticsTest(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, strings.Repeat(" ", statisticsBodyLimit+1))
		})
		if _, err := instance.ReadServerStatistics(t.Context()); !errors.Is(err, ErrOutputLimit) {
			t.Fatalf("oversized statistics error = %v", err)
		}
	})
	t.Run("unexpected format", func(t *testing.T) {
		instance, _ := configuredStatisticsTest(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"json-stats-version":"1.8","opcodes":{"QUERY":7}}`)
		})
		if _, err := instance.ReadServerStatistics(t.Context()); !errors.Is(err, ErrStatisticsFormat) {
			t.Fatalf("invalid statistics error = %v", err)
		}
	})
	t.Run("no redirects", func(t *testing.T) {
		destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("statistics request followed redirect")
		}))
		defer destination.Close()
		instance, _ := configuredStatisticsTest(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, destination.URL, http.StatusFound)
		})
		if _, err := instance.ReadServerStatistics(t.Context()); !errors.Is(err, errStatisticsHTTP) {
			t.Fatalf("redirect statistics error = %v", err)
		}
	})
	t.Run("response body deadline", func(t *testing.T) {
		instance, _ := configuredStatisticsTest(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		start := time.Now()
		if _, err := instance.ReadServerStatistics(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled statistics response error = %v", err)
		}
		if elapsed := time.Since(start); elapsed > statisticsTimeout+time.Second {
			t.Fatalf("statistics request exceeded its deadline: %v", elapsed)
		}
	})
}

func TestStatisticsChannelLoopbackScope(t *testing.T) {
	cfg := testConfig(t)
	instance := openInstance(t, cfg)
	writeFile(t, cfg.MainConfig, `statistics-channels { inet 192.0.2.10 port 18088; };`)
	if _, err := instance.ReadServerStatistics(t.Context()); !errors.Is(err, ErrNoStatisticsChannel) {
		t.Fatalf("non-loopback configuration error = %v", err)
	}
	for from, want := range map[string]string{
		"0.0.0.0:18088":         "127.0.0.1:18088",
		"[::]:18088":            "[::1]:18088",
		"127.0.0.5:18088":       "127.0.0.5:18088",
		"[::ffff:127.0.0.5]:80": "127.0.0.5:80",
	} {
		if got := localStatisticsEndpoint(netip.MustParseAddrPort(from)); got.String() != want {
			t.Errorf("loopback destination for %s = %s, want %s", from, got, want)
		}
	}
}

func configuredStatisticsTest(t *testing.T, handler http.HandlerFunc) (*Instance, netip.AddrPort) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	endpoint := netip.MustParseAddrPort(server.Listener.Addr().String())
	cfg := testConfig(t)
	writeFile(t, cfg.MainConfig, fmt.Sprintf(`statistics-channels {
		inet 192.0.2.10 port 18088;
		inet * port %d;
	};`, endpoint.Port()))
	return openInstance(t, cfg), endpoint
}
