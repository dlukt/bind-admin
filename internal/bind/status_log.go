package bind

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

const statusLogLimit = 256 << 10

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

// RecentZoneEvents reads the end of one operator-approved named log. It returns
// only recognized event types and scalar values. Paths, remote addresses, key
// names and arbitrary diagnostic text remain in the original log.
func (b *Instance) RecentZoneEvents(ctx context.Context) (map[ZoneID]ZoneEvents, error) {
	if b.cfg.StatusLog == "" {
		return nil, ErrNoStatusLog
	}
	file, _, err := b.OpenRead(b.cfg.WorkDir, b.cfg.StatusLog)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	start := max(0, info.Size()-statusLogLimit-1)
	data, err := io.ReadAll(io.NewSectionReader(file, start, info.Size()-start))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	text := string(data)
	if start > 0 {
		// Include a byte of lookbehind to detect a line at the read boundary.
		_, text, _ = strings.Cut(text, "\n")
	}
	if end := strings.LastIndexByte(text, '\n'); end >= 0 {
		text = text[:end+1]
	} else {
		text = ""
	}
	events := make(map[ZoneID]ZoneEvents)
	position := 0
	for line := range strings.SplitSeq(text, "\n") {
		position++
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		readStatusEvent(events, strings.TrimSuffix(line, "\r"), position)
	}
	return events, nil
}

func readStatusEvent(events map[ZoneID]ZoneEvents, line string, position int) {
	at, event := logTimestamp(line)
	for _, prefix := range []string{"zoneload: ", "xfer-in: "} {
		event = strings.TrimPrefix(event, prefix)
	}
	for _, prefix := range []string{"notice: ", "info: ", "warning: ", "error: "} {
		event = strings.TrimPrefix(event, prefix)
	}
	if fields, ok := strings.CutPrefix(event, "zone "); ok {
		readZoneLogEvent(events, at, fields, position)
		return
	}

	// BIND can prefix incoming transfer events with a pointer value.
	if strings.HasPrefix(event, "0x") {
		_, event, _ = strings.Cut(event, ": ")
	}
	if fields, ok := strings.CutPrefix(event, "transfer of '"); ok {
		target, detail, found := strings.Cut(fields, "' from ")
		_, result, tagged := strings.Cut(detail, ": Transfer status: ")
		id, valid := logZoneID(target)
		if found && tagged && valid && result != "success" && result != "up to date" {
			entry := events[id]
			entry.Transfer = ZoneTransfer{Time: at, Failed: true}
			events[id] = entry
		}
	}
}

func readZoneLogEvent(events map[ZoneID]ZoneEvents, at, fields string, position int) {
	target, detail, found := strings.Cut(fields, ": ")
	id, valid := logZoneID(target)
	if !found || !valid {
		return
	}
	entry := events[id]
	if result, ok := strings.CutPrefix(detail, "transferred serial "); ok {
		serial, _, _ := strings.Cut(result, ":")
		if parsed := statusNumber(serial); parsed != nil {
			entry.Transfer = ZoneTransfer{Time: at, Serial: parsed}
			events[id] = entry
		}
		return
	}
	reason := loadErrorReason(detail)
	if reason == "" || (reason == "Failed" && entry.LoadError.Time == at && entry.LoadError.Reason != "") {
		return
	}
	entry.LoadError = ZoneLoadError{Time: at, Reason: reason, Position: position}
	events[id] = entry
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

func logZoneID(value string) (ZoneID, bool) {
	value = strings.TrimSuffix(strings.TrimSuffix(value, " (signed)"), " (unsigned)")
	name, rest, ok := strings.Cut(value, "/")
	if !ok || name == "" || rest == "" {
		return ZoneID{}, false
	}
	class, view, _ := strings.Cut(rest, "/")
	id, err := NewZoneID(view, class, name)
	return id, err == nil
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
