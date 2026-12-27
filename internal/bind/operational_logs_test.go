package bind

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperationalLogsReadApprovedBoundedExcerpts(t *testing.T) {
	cfg := testConfig(t)
	logDir := makeDir(t, cfg.WorkDir, "logs")
	cfg.StatusLog = filepath.Join(logDir, "status.log")
	outside := filepath.Join(t.TempDir(), "outside.log")
	writeFile(t, outside, "zone example.test/IN: loaded serial 9000\n")
	link(t, outside, filepath.Join(logDir, "outside-link.log"))

	channels := fmt.Sprintf(`logging {
		channel outside { file %q; };
		channel escape { file "outside-link.log"; };
		channel status { file "status.log"; };
		channel zone_events { file "zones.log"; };
		channel missing { file "missing.log"; };
		channel empty { file "empty.log"; };
		channel extra { file "extra.log"; };
	};`, outside)
	writeFile(t, cfg.MainConfig, `
		include "logging.conf";
		options { directory "logs"; };
		zone "example.test" { type primary; file "example.db"; };
	`)
	writeFile(t, filepath.Join(cfg.WorkDir, "logging.conf"), channels)
	writeFile(t, cfg.StatusLog, "26-Dec-2026 12:00:02.044 general: info: running\n")
	writeFile(t, filepath.Join(logDir, "empty.log"), "unsupported message client-address key-name <private>\n")
	writeFile(t, filepath.Join(logDir, "extra.log"), "zone example.test/IN: loaded serial 9000\n")

	var text strings.Builder
	text.WriteString("zone example.test/IN: transferred serial 4294967295: TSIG 'private'\n")
	text.WriteString(strings.Repeat("ignored diagnostics\n", statusLogLimit/20))
	for n := uint32(1); n <= logEventLimit; n++ {
		fmt.Fprintf(&text, "zone example.test/IN: loaded serial %d\n", n)
	}
	text.WriteString("2026-12-26T14:00:00Z xfer-in: info: zone example.test/IN: transferred serial 42: TSIG 'private'\n")
	text.WriteString("zone unknown.test/IN: loaded serial 1000\nzone example.test/IN: loaded serial 2000")
	writeFile(t, filepath.Join(logDir, "zones.log"), text.String())

	logs, err := openInstance(t, cfg).ReadOperationalLogs(t.Context())
	if err != nil || len(logs.Files) != logFileLimit || !logs.Limited {
		t.Fatalf("log sources = %+v, %v", logs, err)
	}
	status, zones, missing, empty := logs.Files[0], logs.Files[1], logs.Files[2], logs.Files[3]
	if status.Name != "BIND_STATUS_LOG" || len(status.Events) != 1 || status.Events[0].Label != "LogEvent.Running" {
		t.Fatalf("status source = %+v", status)
	}
	if missing.Name != "missing.log" || !errors.Is(missing.Err, fs.ErrNotExist) || empty.Name != "empty.log" || len(empty.Events) != 0 {
		t.Fatalf("missing and empty sources = %+v, %+v", missing, empty)
	}
	if zones.Name != "zones.log" || len(zones.Events) != logEventLimit || !zones.Limited {
		t.Fatalf("zone source = %+v", zones)
	}
	first, last := zones.Events[0], zones.Events[logEventLimit-1]
	if first.Label != "LogEvent.Transferred" || first.Serial == nil || *first.Serial != 42 ||
		first.Time != "2026-12-26T14:00:00Z" || first.Zone != (ZoneID{Name: "example.test.", Class: "IN", View: DefaultView}) ||
		last.Label != "LogEvent.ZoneLoaded" || last.Serial == nil || *last.Serial != 2 {
		t.Fatalf("newest and oldest events = %+v, %+v", first, last)
	}
}
