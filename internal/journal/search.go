package journal

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/deicod/auth/core"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/appconfig"
	"github.com/google/uuid"
)

const journalPageSize = 50
const journalBatchSize = 128

// Filter uses an inclusive start and exclusive end. The zero value leaves a
// field unrestricted. Actor and Target are literal, case-insensitive terms.
type Filter struct {
	Actor          string
	Target         string
	TargetKindHint access.Kind // Matches the kind when Target names its localized label.
	From           time.Time
	Until          time.Time
	Action         Action
	Result         Result
	Before         Cursor
}

// Cursor identifies the last displayed event, including its tie-breaker.
type Cursor struct {
	time int64
	id   int64
}

func ParseCursor(value string) (Cursor, error) {
	if value == "" {
		return Cursor{}, nil
	}
	stamp, id, found := strings.Cut(value, ".")
	beforeTime, timeErr := strconv.ParseInt(stamp, 10, 64)
	beforeID, idErr := strconv.ParseInt(id, 10, 64)
	if !found || timeErr != nil || idErr != nil || beforeID <= 0 {
		return Cursor{}, errors.New("invalid journal cursor")
	}
	return Cursor{time: beforeTime, id: beforeID}, nil
}

func (c Cursor) String() string {
	if c.id == 0 {
		return ""
	}
	return strconv.FormatInt(c.time, 10) + "." + strconv.FormatInt(c.id, 10)
}

// Entry contains displayable event fields. The flags distinguish masked
// identifiers from anonymous actors and category-level targets.
type Entry struct {
	Event
	ActorMasked  bool
	TargetMasked bool
}

type Page struct {
	Entries []Entry
	Next    Cursor
}

type Search func(context.Context, core.UserPublic, access.Grants, Filter) (Page, error)

type searchQuery struct {
	from, through int64
	before        Cursor
	action        Action
	result        Result
	allTargets    bool
	targets       []byte
}

type storedEvent struct {
	ID           int64
	ActorID      string
	OccurredAtUs int64
	TargetKind   string
	TargetID     string
	Action       string
	Result       string
}

// Search scopes the database scan to the viewer's current grants. Text
// matching works on the same redacted fields returned to the viewer.
func (s *Store) Search(ctx context.Context, user core.UserPublic, grants access.Grants, filter Filter) (Page, error) {
	if (filter.Action != "" && !filter.Action.Valid()) || (filter.Result != "" && !filter.Result.Valid()) {
		return Page{}, errors.New("invalid journal action or result")
	}
	all, targets := grants.JournalTargets(user)
	if !all && len(targets) == 0 {
		return Page{}, nil
	}
	query := searchQuery{
		from: math.MinInt64, through: math.MaxInt64, before: filter.Before,
		action: filter.Action, result: filter.Result, allTargets: all, targets: []byte("[]"),
	}
	if !all {
		var err error
		query.targets, err = json.Marshal(targets)
		if err != nil {
			return Page{}, err
		}
	}
	if !filter.From.IsZero() {
		query.from = filter.From.UnixMicro()
	}
	if !filter.Until.IsZero() {
		query.through = filter.Until.UnixMicro() - 1
	}
	if query.before.id == 0 {
		query.before = Cursor{time: math.MaxInt64, id: math.MaxInt64}
	}
	actor, target := strings.ToLower(filter.Actor), strings.ToLower(filter.Target)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var page Page
	var lastMatch Cursor
	for {
		rows, err := s.listEvents(ctx, query)
		if err != nil {
			return Page{}, err
		}
		for _, row := range rows {
			query.before = Cursor{time: row.OccurredAtUs, id: row.ID}
			entry := row.entry()
			if !entry.matches(actor, target, filter.TargetKindHint) {
				continue
			}
			if len(page.Entries) == journalPageSize {
				page.Next = lastMatch
				return page, nil
			}
			page.Entries = append(page.Entries, entry)
			lastMatch = query.before
		}
		if len(rows) < journalBatchSize {
			return page, nil
		}
	}
}

func (row storedEvent) entry() Entry {
	entry := Entry{Event: Event{
		Actor: core.ID(row.ActorID), Time: time.UnixMicro(row.OccurredAtUs).UTC(),
		Target: access.Object{Kind: access.Kind(row.TargetKind), ID: row.TargetID},
		Action: Action(row.Action), Result: Result(row.Result),
	}}
	if row.ActorID != "" && !accountID(row.ActorID) {
		entry.Actor, entry.ActorMasked = "", true
	}
	var validID bool
	switch entry.Target.Kind {
	case access.Account:
		validID = accountID(row.TargetID)
	case access.Configuration:
		validID = filepath.IsAbs(row.TargetID) && filepath.Clean(row.TargetID) == row.TargetID
	case access.Zones:
		validID = zoneID(row.TargetID)
	case access.Operations:
		switch entry.Action {
		case StartService, StopService, RestartService, Reconfigure, FlushCache, FlushCacheName, FlushCacheTree, QueryDNS:
			validID = appconfig.ValidServiceUnit(row.TargetID)
		}
	case access.Overview, access.Administration, access.Journal, access.Session, access.Preferences, access.HTTP:
	default:
		entry.Target.Kind, entry.TargetMasked = "", true
	}
	if row.TargetID != "" && (!validID || !utf8.ValidString(row.TargetID) || strings.ContainsFunc(row.TargetID, unicode.IsControl)) {
		entry.Target.ID, entry.TargetMasked = "", true
	}
	if !entry.Action.Valid() {
		entry.Action = ""
	}
	if !entry.Result.Valid() {
		entry.Result = ""
	}
	return entry
}

func accountID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id.String() == raw
}

func zoneID(raw string) bool {
	view, rest, viewFound := strings.Cut(raw, "/")
	class, name, classFound := strings.Cut(rest, "/")
	return viewFound && classFound && view != "" && class != "" && strings.HasSuffix(name, ".")
}

func (e Entry) matches(actor, target string, hint access.Kind) bool {
	actorID := string(e.Actor)
	if actorID == "" && !e.ActorMasked {
		actorID = "anonymous"
	}
	targetText := string(e.Target.Kind) + " " + e.Target.ID
	return strings.Contains(strings.ToLower(actorID), actor) &&
		((hint != "" && e.Target.Kind == hint) || strings.Contains(strings.ToLower(targetText), target))
}
