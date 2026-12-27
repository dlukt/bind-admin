package bind

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

const (
	statusLogLimit       = 256 << 10
	statusLogTargetLimit = 2048
)

var ErrNoStatusLog = errors.New("no BIND status log has been configured")

type ZoneLoadError struct {
	Time     string
	Reason   string
	Position int
}

type ZoneTransfer struct {
	Time   string
	Serial *uint32
	Failed bool
}

type ZoneEvents struct {
	LoadError ZoneLoadError
	Transfer  ZoneTransfer
}

type statusLogRecord struct {
	target string
	event  ZoneEvents
}

// StatusLog is a bounded snapshot of recognized events from the configured log.
type StatusLog []statusLogRecord

// ReadStatusLog reads the end of one operator-approved named log. It returns
// only recognized event types and scalar values. Paths, remote addresses, key
// names and arbitrary diagnostic text remain in the original log.
func (b *Instance) ReadStatusLog(ctx context.Context) (StatusLog, error) {
	if b.cfg.StatusLog == "" {
		return nil, ErrNoStatusLog
	}
	text, _, err := b.readLogTail(ctx, b.cfg.StatusLog)
	if err != nil {
		return nil, err
	}
	var records StatusLog
	position := 0
	for line := range strings.SplitSeq(text, "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		position++
		target, event := parseStatusEvent(strings.TrimSuffix(line, "\r"))
		if target != "" && len(target) <= statusLogTargetLimit {
			event.LoadError.Position = position
			records = append(records, statusLogRecord{target: target, event: event})
		}
	}
	return records, nil
}

func (b *Instance) readLogTail(ctx context.Context, path string) (text string, limited bool, err error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	file, _, err := b.OpenRead(b.cfg.WorkDir, path)
	if err != nil {
		return "", false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", false, err
	}
	start := max(0, info.Size()-statusLogLimit)
	// A byte of lookbehind lets us distinguish a complete first line.
	offset := max(0, start-1)
	data, err := io.ReadAll(io.NewSectionReader(file, offset, info.Size()-offset))
	if err != nil {
		return "", false, err
	}
	text = string(data)
	if start > 0 {
		_, text, _ = strings.Cut(text, "\n")
	}
	if end := strings.LastIndexByte(text, '\n'); end >= 0 {
		text = text[:end+1]
	} else {
		text = ""
	}
	return text, start > 0, ctx.Err()
}

// ZoneEvents assigns events to declarations in the full inventory. It omits
// unrecognized or ambiguous labels before the caller applies object grants.
func (log StatusLog) ZoneEvents(inventory *Inventory) map[ZoneID]ZoneEvents {
	events := make(map[ZoneID]ZoneEvents)
	for _, record := range log {
		id, found := inventory.statusLogZone(record.target)
		if !found {
			continue
		}
		entry := events[id]
		load := record.event.LoadError
		if load.Reason != "" && (load.Reason != "Failed" || load.Time != entry.LoadError.Time || entry.LoadError.Reason == "") {
			entry.LoadError = load
		}
		if transfer := record.event.Transfer; transfer.Failed || transfer.Serial != nil {
			entry.Transfer = transfer
		}
		events[id] = entry
	}
	return events
}

func parseStatusEvent(line string) (string, ZoneEvents) {
	at, event := statusLogMessage(line)
	return parseZoneStatusEvent(at, event)
}

func statusLogMessage(line string) (at, event string) {
	at, event = logTimestamp(line)
	for _, prefix := range []string{"general: ", "zoneload: ", "xfer-in: "} {
		event = strings.TrimPrefix(event, prefix)
	}
	for _, prefix := range []string{"notice: ", "info: ", "warning: ", "error: "} {
		event = strings.TrimPrefix(event, prefix)
	}
	return at, event
}

func parseZoneStatusEvent(at, event string) (string, ZoneEvents) {
	if fields, ok := strings.CutPrefix(event, "zone "); ok {
		return parseZoneLogEvent(at, fields)
	}

	// BIND can prefix incoming transfer events with a pointer value.
	if strings.HasPrefix(event, "0x") {
		_, event, _ = strings.Cut(event, ": ")
	}
	if fields, ok := strings.CutPrefix(event, "transfer of '"); ok {
		target, detail, found := strings.Cut(fields, "' from ")
		_, result, tagged := strings.Cut(detail, ": Transfer status: ")
		if found && tagged && result != "success" && result != "up to date" {
			return target, ZoneEvents{Transfer: ZoneTransfer{Time: at, Failed: true}}
		}
	}
	return "", ZoneEvents{}
}

func parseZoneLogEvent(at, fields string) (string, ZoneEvents) {
	target, detail, found := strings.Cut(fields, ": ")
	if !found {
		return "", ZoneEvents{}
	}
	if result, ok := strings.CutPrefix(detail, "transferred serial "); ok {
		serial, _, _ := strings.Cut(result, ":")
		if parsed := statusNumber(serial); parsed != nil {
			return target, ZoneEvents{Transfer: ZoneTransfer{Time: at, Serial: parsed}}
		}
	}
	if reason := loadErrorReason(detail); reason != "" {
		return target, ZoneEvents{LoadError: ZoneLoadError{Time: at, Reason: reason}}
	}
	return "", ZoneEvents{}
}

func loadErrorReason(detail string) string {
	switch {
	case detail == "not loaded due to errors.":
		return "Failed"
	case detail == "loading zone: no master file configured":
		return "Missing"
	case strings.HasPrefix(detail, "loading from master file "):
		pos := strings.LastIndex(detail, " failed: ")
		if pos < 0 {
			return ""
		}
		switch detail[pos+len(" failed: "):] {
		case "file not found":
			return "Missing"
		case "permission denied":
			return "Permission"
		case "syntax error", "unexpected end of input":
			return "Syntax"
		default:
			return "Failed"
		}
	default:
		return ""
	}
}

func (i *Inventory) statusLogZone(label string) (ZoneID, bool) {
	labels := []string{label}
	for _, suffix := range []string{" (signed)", " (unsigned)"} {
		if without, ok := strings.CutSuffix(label, suffix); ok {
			labels = append(labels, without)
		}
	}
	var match ZoneID
	for _, value := range labels {
		var offset int
		// The logger uses slashes to delimit the name, class and view. A
		// slash can also occur in the DNS name or view. Compare the possible
		// interpretations to all declarations, including ungranted ones.
		for index := strings.IndexByte(value, '/'); index >= 0; index = strings.IndexByte(value[offset:], '/') {
			offset += index + 1
			name := value[:offset-1]
			class, view, _ := strings.Cut(value[offset:], "/")
			if class == "" {
				continue
			}
			id, err := NewZoneID(view, class, name)
			if err != nil || len(i.zones[id]) == 0 {
				continue
			}
			if len(i.zones[id]) > 1 || (match != (ZoneID{}) && match != id) {
				return ZoneID{}, false
			}
			match = id
		}
	}
	return match, match != (ZoneID{})
}

func logTimestamp(line string) (string, string) {
	first, rest, found := strings.Cut(line, " ")
	if !found {
		return "", line
	}
	if _, err := time.Parse(time.RFC3339Nano, first); err == nil {
		return first, rest
	}
	second, event, found := strings.Cut(rest, " ")
	date := first + " " + second
	if _, err := time.Parse("02-Jan-2006 15:04:05", date); found && err == nil {
		return date, event
	}
	return "", line
}
