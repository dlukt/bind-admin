package http

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/dlukt/bind-admin/components/sidebar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) sectionPage(section layouts.Section) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		message := ""
		if r.Method == http.MethodGet {
			kind, path, _ := strings.Cut(cookieValue(r, noticeCookie), ":")
			if section.Path == path {
				message = preferenceNotice(kind)
				h.setPreferenceCookie(w, r, noticeCookie, "", -1)
			}
		}
		h.renderSection(w, r, section, http.StatusOK, message)
	}
}

func (h *handler) renderSection(
	w http.ResponseWriter, r *http.Request, section layouts.Section, status int, message string,
) {
	locale := h.catalog.Resolve(cookieValue(r, languageCookie), strings.Join(r.Header.Values("Accept-Language"), ","))
	page := layouts.ApplicationPage{
		Canonical:        h.canonical(section.Path),
		Locale:           locale,
		Section:          section,
		Theme:            requestTheme(r),
		SidebarCollapsed: cookieValue(r, sidebar.StateCookieName) == "false",
		Message:          message,
		MessageIsError:   status >= http.StatusBadRequest,
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Accept-Language, Cookie")
	w.Header().Set("Content-Language", locale.Language)

	var body bytes.Buffer
	if err := pages.Section(page).Render(r.Context(), &body); err != nil {
		http.Error(w, locale.Text("PageRenderFailed"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = body.WriteTo(w)
}

func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}
