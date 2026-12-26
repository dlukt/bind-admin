package http

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) renderJournal(w http.ResponseWriter, r *http.Request, page layouts.ApplicationPage, status int) {
	user := requestIdentity(r).user
	object := sectionAccess[layouts.JournalPath].Object
	showError := func(code int, message string, result journal.Result) {
		status = code
		page.Message, page.MessageIsError = message, true
		h.audit(r, user.ID, object, journal.ViewPage, result)
	}
	var matches journal.Page
	filter, err := parseJournalFilter(r.URL.RawQuery)
	switch {
	case err != nil:
		showError(http.StatusBadRequest, "JournalFiltersInvalid", journal.InvalidInput)
	case h.readJournal == nil:
		showError(http.StatusServiceUnavailable, "JournalUnavailable", journal.Failed)
	default:
		search := filter
		if strings.EqualFold(search.Actor, page.Locale.Text("JournalAnonymous")) {
			search.Actor = "anonymous"
		}
		for _, kind := range journalTargetKinds {
			if strings.EqualFold(search.Target, page.Locale.Text("JournalTarget."+string(kind))) {
				search.TargetKindHint = kind
				break
			}
		}
		matches, err = h.readJournal(r.Context(), user, h.grants, search)
		if err != nil {
			showError(http.StatusServiceUnavailable, "JournalUnavailable", journal.Failed)
		}
	}
	var older, latest string
	if matches.Next.String() != "" {
		older = journalLink(filter, matches.Next.String())
	}
	if filter.Before.String() != "" {
		latest = journalLink(filter, "")
	}
	if err := renderDocument(w, r, page.Locale, status, pages.Journal(page, filter, matches.Entries, older, latest)); err != nil {
		h.audit(r, user.ID, object, journal.ViewPage, journal.Failed)
	}
}

var journalTargetKinds = []access.Kind{
	access.Overview, access.Configuration, access.Zones, access.Operations, access.Administration,
	access.Journal, access.Account, access.Session, access.Preferences, access.HTTP,
}

var errJournalFilter = errors.New("invalid journal filter")

func parseJournalFilter(raw string) (journal.Filter, error) {
	if len(raw) > 4096 {
		return journal.Filter{}, errJournalFilter
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return journal.Filter{}, errJournalFilter
	}
	for _, key := range []string{"actor", "target", "from", "through", "action", "result", "before"} {
		if len(values[key]) > 1 {
			return journal.Filter{}, errJournalFilter
		}
	}
	filter := journal.Filter{
		Actor: strings.TrimSpace(values.Get("actor")), Target: strings.TrimSpace(values.Get("target")),
		Action: journal.Action(values.Get("action")), Result: journal.Result(values.Get("result")),
	}
	if !validJournalTerm(filter.Actor) || !validJournalTerm(filter.Target) ||
		(filter.Action != "" && !filter.Action.Valid()) || (filter.Result != "" && !filter.Result.Valid()) {
		return journal.Filter{}, errJournalFilter
	}
	filter.Before, err = journal.ParseCursor(values.Get("before"))
	if err != nil {
		return journal.Filter{}, errJournalFilter
	}
	if from := values.Get("from"); from != "" {
		filter.From, err = time.Parse(time.DateOnly, from)
		if err != nil {
			return journal.Filter{}, errJournalFilter
		}
	}
	if through := values.Get("through"); through != "" {
		end, err := time.Parse(time.DateOnly, through)
		if err != nil || (!filter.From.IsZero() && end.Before(filter.From)) {
			return journal.Filter{}, errJournalFilter
		}
		filter.Until = end.AddDate(0, 0, 1)
	}
	return filter, nil
}

func validJournalTerm(term string) bool {
	return utf8.ValidString(term) && utf8.RuneCountInString(term) <= pages.JournalMaxTerm &&
		!strings.ContainsFunc(term, unicode.IsControl)
}

func journalLink(filter journal.Filter, cursor string) string {
	values := make(url.Values)
	for key, value := range map[string]string{
		"actor": filter.Actor, "target": filter.Target, "action": string(filter.Action), "result": string(filter.Result), "before": cursor,
	} {
		if value != "" {
			values.Set(key, value)
		}
	}
	if !filter.From.IsZero() {
		values.Set("from", filter.From.Format(time.DateOnly))
	}
	if !filter.Until.IsZero() {
		values.Set("through", filter.Until.AddDate(0, 0, -1).Format(time.DateOnly))
	}
	if len(values) == 0 {
		return layouts.JournalPath
	}
	return layouts.JournalPath + "?" + values.Encode()
}
