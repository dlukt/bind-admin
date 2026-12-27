package bind

import (
	"context"
	"path/filepath"
	"strings"
	"time"
	"unicode"
)

const (
	logFileLimit   = 4
	logEventLimit  = 25
	logReadTimeout = 5 * time.Second
)

// LogEvent projects a recognized event. Zone identifies a declaration from
// the configured inventory. Label comes from the fixed set of event types.
type LogEvent struct {
	Zone   ZoneID
	Time   string
	Label  string
	Serial *uint32
}

type LogExcerpt struct {
	Name    string
	Events  []LogEvent
	Limited bool
	Err     error
}

type OperationalLogs struct {
	Files   []LogExcerpt
	Limited bool
}

// ReadOperationalLogs reads the explicitly designated status log and approved
// file channels in BIND configuration order. Each file has its own read result.
func (b *Instance) ReadOperationalLogs(ctx context.Context) (OperationalLogs, error) {
	ctx, cancel := context.WithTimeout(ctx, logReadTimeout)
	defer cancel()
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return OperationalLogs{}, err
	}
	inventory, err := scan.inventory(ctx)
	if err != nil {
		return OperationalLogs{}, err
	}

	var logs OperationalLogs
	seen := make(map[string]bool)
	add := func(path, name string) {
		if seen[path] {
			return
		}
		if len(logs.Files) == logFileLimit {
			logs.Limited = true
			return
		}
		seen[path] = true
		logs.Files = append(logs.Files, b.readLogExcerpt(ctx, path, name, inventory))
	}
	if b.cfg.StatusLog != "" {
		add(b.cfg.StatusLog, "BIND_STATUS_LOG")
	}
	for _, source := range b.configuredLogFiles(ctx, scan) {
		name := strings.Map(func(r rune) rune {
			if unicode.IsPrint(r) {
				return r
			}
			return '�'
		}, filepath.Base(source.Path))
		add(source.Path, name)
		if logs.Limited {
			break
		}
	}
	return logs, ctx.Err()
}

func (b *Instance) readLogExcerpt(ctx context.Context, path, name string, inventory *Inventory) LogExcerpt {
	text, limited, err := b.readLogTail(ctx, path)
	excerpt := LogExcerpt{Name: name, Limited: limited, Err: err}
	if err != nil {
		return excerpt
	}
	for text = strings.TrimSuffix(text, "\n"); text != ""; {
		if err := ctx.Err(); err != nil {
			return LogExcerpt{Name: name, Err: err}
		}
		split := strings.LastIndexByte(text, '\n')
		line := strings.TrimSuffix(text[split+1:], "\r")
		text = text[:max(0, split)]
		if event, ok := logExcerptEvent(inventory, line); ok {
			if len(excerpt.Events) == logEventLimit {
				excerpt.Limited = true
				break
			}
			excerpt.Events = append(excerpt.Events, event)
		}
	}
	return excerpt
}

func logExcerptEvent(inventory *Inventory, line string) (LogEvent, bool) {
	at, message := statusLogMessage(line)
	event := LogEvent{Time: at}
	switch message {
	case "running":
		event.Label = "LogEvent.Running"
	case "all zones loaded":
		event.Label = "LogEvent.ZonesLoaded"
	case "reloading configuration succeeded":
		event.Label = "LogEvent.Reconfigured"
	case "shutting down":
		event.Label = "LogEvent.Shutdown"
	default:
		var target string
		target, event.Label, event.Serial = logZoneEvent(at, message)
		if target == "" || len(target) > statusLogTargetLimit {
			return LogEvent{}, false
		}
		id, found := inventory.statusLogZone(target)
		if !found {
			return LogEvent{}, false
		}
		event.Zone = id
	}
	return event, true
}

func logZoneEvent(at, message string) (target, label string, serial *uint32) {
	target, status := parseZoneStatusEvent(at, message)
	switch {
	case status.LoadError.Reason != "":
		return target, "LoadError." + status.LoadError.Reason, nil
	case status.Transfer.Failed:
		return target, "LogEvent.TransferFailed", nil
	case status.Transfer.Serial != nil:
		return target, "LogEvent.Transferred", status.Transfer.Serial
	}
	if zone, ok := strings.CutPrefix(message, "zone "); ok {
		target, detail, _ := strings.Cut(zone, ": ")
		if value, ok := strings.CutPrefix(detail, "loaded serial "); ok {
			number, _, _ := strings.Cut(value, " ")
			if serial := statusNumber(number); serial != nil {
				return target, "LogEvent.ZoneLoaded", serial
			}
		}
	}
	return "", "", nil
}
