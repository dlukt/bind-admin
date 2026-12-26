package http

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) readBindObject(r *http.Request, kind access.Kind, id string) bool {
	return h.grants.Allows(requestIdentity(r).user, access.Rule{
		Permission: access.Read, Object: access.Object{Kind: kind, ID: id},
	})
}

func (h *handler) bindInventory(r *http.Request) (*bind.Inventory, pages.BindProblem) {
	if h.bind == nil {
		return nil, pages.BindProblem{Message: "BindConfigurationUnavailable"}
	}
	inventory, err := h.bind.Inventory(r.Context())
	if err == nil {
		return inventory, pages.BindProblem{}
	}
	problem := pages.BindProblem{Message: "BindConfigurationUnavailable"}
	var configError *bind.ConfigError
	if errors.As(err, &configError) {
		if h.readBindObject(r, access.Configuration, configError.Source.File) {
			problem.Source = configError.Source
		}
		if configError.HasSyntaxProblem() {
			problem.Message = "BindConfigurationSyntax"
		}
	}
	problem.Message = bindProblemMessage(err, problem.Message)
	return nil, problem
}

func bindProblemMessage(err error, fallback string) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, bind.ErrOutsideRoots):
		return "BindOutsideRoots"
	case errors.Is(err, fs.ErrNotExist):
		return "BindPathMissing"
	case errors.Is(err, fs.ErrPermission):
		return "BindPermission"
	case errors.Is(err, context.DeadlineExceeded):
		return "BindTimeout"
	case errors.Is(err, bind.ErrOutputLimit), errors.Is(err, bind.ErrStatusOutput):
		return "BindStatusOutput"
	default:
		return fallback
	}
}

func (h *handler) bindResponse(
	w http.ResponseWriter, r *http.Request, page layouts.ApplicationPage, status int,
	path string, fragment datastar.Element, document func(layouts.ApplicationPage) templ.Component,
) {
	var err error
	if status == http.StatusOK && r.Method == http.MethodGet && datastar.IsRequest(r) {
		w.Header().Set("Vary", "Accept-Language, Cookie, Datastar-Request")
		w.Header().Set("Content-Language", page.Locale.Language)
		err = datastar.WriteSSE(w, r, []datastar.Element{fragment}, map[string]string{"navigationURL": path})
	} else {
		page.Canonical = h.base.String() + path
		page.Navigate = true
		err = renderDocument(w, r, page.Locale, status, document(page))
	}
	if err != nil {
		h.audit(r, requestIdentity(r).user.ID, sectionAccess[page.Section.Path].Object, journal.ViewPage, journal.Failed)
	}
}

func bindSearchQuery(query url.Values) (string, bool) {
	term := strings.TrimSpace(query.Get("q"))
	return term, validBindQuery(term, pages.BindSearchLimit)
}

func validBindQuery(value string, limit int) bool {
	return utf8.ValidString(value) && utf8.RuneCountInString(value) <= limit &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func bindPath(route string, params ...string) string {
	query := make(url.Values)
	for i := 0; i < len(params); i += 2 {
		if params[i+1] != "" {
			query.Set(params[i], params[i+1])
		}
	}
	if len(query) == 0 {
		return route
	}
	return route + "?" + query.Encode()
}

func bindMatch(term string, fields ...string) bool {
	for _, field := range fields {
		if strings.Contains(strings.ToLower(field), term) {
			return true
		}
	}
	return false
}
