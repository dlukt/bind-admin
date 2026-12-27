package bind

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/dlukt/namedzone"
)

var (
	ErrStatusOutput      = errors.New("unrecognized BIND status response")
	ErrZoneStatusTarget  = errors.New("BIND does not provide status for this zone target")
	ErrZoneUnloaded      = errors.New("the running instance has configured this zone but has no loaded data")
	errZoneAbsent        = errors.New("the running instance has no zone declaration for this target")
	ErrZoneStatusChanged = errors.New("the running zone differs from the configuration")
)

// Version returns the version of the configured named executable.
func (b *Instance) Version(ctx context.Context) (string, error) {
	return b.toolVersion(ctx, b.cfg.Tools.Named)
}

type ServiceStatus struct {
	Started          time.Time
	LastConfigured   time.Time
	Zones            *uint32
	TransfersRunning *uint32
	TransfersQueued  *uint32
	FirstRefresh     *uint32
	ReloadFailed     bool
	ReloadInProgress bool
}

// ServiceStatus projects the documented control response onto fields suitable
// for the UI. Raw response text can contain hostnames and unpublished paths.
func (b *Instance) ServiceStatus(ctx context.Context) (ServiceStatus, error) {
	output, err := b.Status(ctx)
	if err != nil {
		return ServiceStatus{}, err
	}
	var running, reloadFailed, reloadInProgress bool
	for line := range strings.SplitSeq(output, "\n") {
		switch strings.TrimSpace(line) {
		case "server is up and running":
			running = true
		case "reload/reconfig failed":
			reloadFailed = true
		case "reload/reconfig in progress":
			reloadInProgress = true
		}
	}
	if !running {
		return ServiceStatus{}, ErrStatusOutput
	}
	fields := statusFields(output)
	zoneCount, _, _ := strings.Cut(fields["number of zones"], " ")
	return ServiceStatus{
		Started:          statusTime(fields["boot time"]),
		LastConfigured:   statusTime(fields["last configured"]),
		Zones:            statusNumber(zoneCount),
		TransfersRunning: statusNumber(fields["xfers running"]),
		TransfersQueued:  statusNumber(fields["xfers deferred"]),
		FirstRefresh:     statusNumber(fields["xfers first refresh"]),
		ReloadFailed:     reloadFailed,
		ReloadInProgress: reloadInProgress,
	}, nil
}

type ZoneStatus struct {
	Serial       uint32
	SignedSerial *uint32
	Loaded       time.Time
	NextRefresh  time.Time
	Expires      time.Time
	Signed       bool
	InlineSigned *bool
	Dynamic      *bool
	KeyMode      string
	NextKeyEvent time.Time
	NextResign   time.Time

	sourceFiles string
}

// ZoneStatus asks RNDC for the zone in the exact class and view. Callers must
// independently authorize both the requested declaration and any in-view source.
func (b *Instance) ZoneStatus(ctx context.Context, zone Zone) (ZoneStatus, error) {
	args, err := rndcZoneArgumentsForType(zone.ID, zone.Type)
	if err != nil {
		return ZoneStatus{}, err
	}
	switch zone.Type {
	case namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneMirror, namedzone.ZoneStub,
		namedzone.ZoneRedirect, namedzone.ZoneStaticStub:
	default:
		return ZoneStatus{}, ErrZoneStatusTarget
	}
	output, err := b.captureRNDC(ctx, append([]string{"zonestatus"}, args...)...)
	if err != nil {
		line, _, _ := strings.Cut(output.stderr, "\n")
		switch line {
		case "rndc: 'zonestatus' failed: not found":
			return ZoneStatus{}, errZoneAbsent
		case "rndc: 'zonestatus' failed: zone not loaded":
			return ZoneStatus{}, ErrZoneUnloaded
		default:
			return ZoneStatus{}, err
		}
	}
	return readZoneStatus(output.stdout, zone)
}

func rndcZoneArgumentsForType(id ZoneID, kind namedzone.ZoneType) ([]string, error) {
	args, err := rndcZoneArguments(id)
	if err != nil {
		return nil, err
	}
	if kind == namedzone.ZoneRedirect {
		if id.Name != "." {
			return nil, ErrZoneStatusTarget
		}
		args[0] = "-redirect"
	}
	return args, nil
}

func rndcZoneArguments(id ZoneID) ([]string, error) {
	canonical, err := NewZoneID(id.View, id.Class, id.Name)
	if err != nil || id != canonical || !validPath(id.Name) || strings.ContainsFunc(id.Name, unicode.IsSpace) ||
		strings.ContainsRune(id.Name, '"') {
		return nil, ErrZoneStatusTarget
	}
	view, ok := statusViewArgument(id.View)
	if !ok {
		return nil, ErrZoneStatusTarget
	}
	return []string{id.Name, id.Class, view}, nil
}

func statusViewArgument(view string) (string, bool) {
	if !validPath(view) {
		return "", false
	}
	if !strings.ContainsFunc(view, unicode.IsSpace) && !strings.ContainsRune(view, '"') {
		return view, true
	}
	// RNDC joins argv into one string. The named lexer removes escaped quotes
	// in quoted arguments while preserving other backslashes.
	if strings.ContainsRune(view, '\\') {
		return "", false
	}
	return quote + strings.ReplaceAll(view, quote, escapedQuote) + quote, true
}

func readZoneStatus(output string, zone Zone) (ZoneStatus, error) {
	fields := statusFields(output)
	name, err := canonicalZoneName(fields["name"])
	serial, signed := statusNumber(fields["serial"]), statusBool(fields["secure"])
	if err != nil || serial == nil || signed == nil || fields["type"] == "" {
		return ZoneStatus{}, ErrStatusOutput
	}
	if name != zone.ID.Name || fields["type"] != string(zone.Type) {
		return ZoneStatus{}, ErrZoneStatusChanged
	}
	var keyMode string
	switch fields["key maintenance"] {
	case "automatic", "on command", "none":
		keyMode = fields["key maintenance"]
	}
	return ZoneStatus{
		Serial:       *serial,
		SignedSerial: statusNumber(fields["signed serial"]),
		Loaded:       statusTime(fields["last loaded"]),
		NextRefresh:  statusTime(fields["next refresh"]),
		Expires:      statusTime(fields["expires"]),
		Signed:       *signed,
		InlineSigned: statusBool(fields["inline signing"]),
		Dynamic:      statusBool(fields["dynamic"]),
		KeyMode:      keyMode,
		NextKeyEvent: statusTime(fields["next key event"]),
		NextResign:   statusTime(fields["next resign time"]),
		sourceFiles:  fields["files"],
	}, nil
}

func statusFields(output string) map[string]string {
	fields := make(map[string]string)
	for line := range strings.SplitSeq(output, "\n") {
		if field, value, ok := strings.Cut(line, ": "); ok {
			fields[field] = strings.TrimSpace(value)
		}
	}
	return fields
}

func statusNumber(value string) *uint32 {
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return nil
	}
	serial := uint32(n)
	return &serial
}

func statusBool(value string) *bool {
	switch value {
	case "yes", "no":
		enabled := value == "yes"
		return &enabled
	default:
		return nil
	}
}

func statusTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC1123, value)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}
