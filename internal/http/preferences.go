package http

import (
	"net/http"

	"github.com/dlukt/bind-admin/internal/localize"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

const (
	languageCookie = "bind_admin_language"
	themeCookie    = "bind_admin_theme"
	noticeCookie   = "bind_admin_preference_notice"
	preferenceAge  = 365 * 24 * 60 * 60
)

func (h *handler) savePreferences(w http.ResponseWriter, r *http.Request) {
	sections := layouts.Sections()
	if err := h.preferenceOrigin.Check(r); err != nil {
		h.renderSection(w, r, sections[0], http.StatusForbidden, "PreferenceRequestRejected")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		h.renderSection(w, r, sections[0], http.StatusUnprocessableEntity, "PreferenceInvalid")
		return
	}
	section, ok := preferenceReturnSection(sections, r.PostForm["returnTo"])
	if !ok {
		h.renderSection(w, r, sections[0], http.StatusUnprocessableEntity, "PreferenceInvalid")
		return
	}

	langs, themes := r.PostForm["language"], r.PostForm["theme"]
	switch {
	case len(langs) == 1 && len(themes) == 0 && localize.Supported(langs[0]):
		h.setPreferenceCookie(w, r, languageCookie, langs[0], preferenceAge)
		h.setPreferenceCookie(w, r, noticeCookie, "language:"+section.Path, 60)
	case len(themes) == 1 && len(langs) == 0 && validTheme(themes[0]):
		h.setPreferenceCookie(w, r, themeCookie, themes[0], preferenceAge)
		h.setPreferenceCookie(w, r, noticeCookie, "theme:"+section.Path, 60)
	default:
		h.renderSection(w, r, section, http.StatusUnprocessableEntity, "PreferenceInvalid")
		return
	}

	w.Header().Set("Cache-Control", "private, no-store")
	http.Redirect(w, r, section.Path, http.StatusSeeOther)
}

func preferenceReturnSection(sections []layouts.Section, values []string) (layouts.Section, bool) {
	if len(values) == 1 {
		for _, section := range sections {
			if section.Path == values[0] {
				return section, true
			}
		}
	}
	return layouts.Section{}, false
}

func (h *handler) setPreferenceCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   r.TLS != nil || h.base.Scheme == "https",
		SameSite: http.SameSiteLaxMode,
	})
}

func requestTheme(r *http.Request) string {
	theme := cookieValue(r, themeCookie)
	if validTheme(theme) {
		return theme
	}
	return "system"
}

func validTheme(theme string) bool {
	return theme == "light" || theme == "dark" || theme == "system"
}

func preferenceNotice(kind string) string {
	switch kind {
	case "language":
		return "LanguageSaved"
	case "theme":
		return "AppearanceSaved"
	default:
		return ""
	}
}
