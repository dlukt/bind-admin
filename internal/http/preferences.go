package http

import (
	"net/http"
	"strings"

	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/localize"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

const (
	languageCookie = "bind_admin_language"
	themeCookie    = "bind_admin_theme"
	noticeCookie   = "bind_admin_notice"
	preferenceAge  = 365 * 24 * 60 * 60
)

func (h *handler) savePreferences(w http.ResponseWriter, r *http.Request) {
	actor := requestIdentity(r).user.ID
	invalid := func(section layouts.Section) {
		h.audit(r, actor, preferencesObject, journal.UpdatePreference, journal.InvalidInput)
		h.renderSection(w, r, section, http.StatusUnprocessableEntity, "PreferenceInvalid")
	}
	sections := h.visibleSections(r)
	overview := layouts.Sections()[0]
	if err := r.ParseForm(); err != nil {
		invalid(overview)
		return
	}

	section, ok := preferenceReturnSection(sections, r.PostForm["returnTo"])
	if !ok {
		invalid(overview)
		return
	}

	langs, themes := r.PostForm["language"], r.PostForm["theme"]
	switch {
	case len(langs) == 1 && len(themes) == 0 && localize.Supported(langs[0]):
		h.setPreferenceCookie(w, r, languageCookie, langs[0], preferenceAge)
		h.setNotice(w, r, "language", section.Path)
	case len(themes) == 1 && len(langs) == 0 && validTheme(themes[0]):
		h.setPreferenceCookie(w, r, themeCookie, themes[0], preferenceAge)
		h.setNotice(w, r, "theme", section.Path)
	default:
		invalid(section)
		return
	}

	h.audit(r, actor, preferencesObject, journal.UpdatePreference, journal.Succeeded)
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

func (h *handler) setNotice(w http.ResponseWriter, r *http.Request, kind, path string) {
	h.setPreferenceCookie(w, r, noticeCookie, kind+":"+path, 60)
}

func (h *handler) takeNotice(w http.ResponseWriter, r *http.Request, currentPath string) string {
	if r.Method != http.MethodGet {
		return ""
	}
	kind, path, _ := strings.Cut(cookieValue(r, noticeCookie), ":")
	if path != currentPath {
		return ""
	}
	h.setPreferenceCookie(w, r, noticeCookie, "", -1)
	return noticeMessage(kind)
}

func noticeMessage(kind string) string {
	switch kind {
	case "language":
		return "LanguageSaved"
	case "theme":
		return "AppearanceSaved"
	case "account-created":
		return "AccountCreated"
	case "role-saved":
		return "RoleSaved"
	case "sessions-revoked":
		return "SessionsRevoked"
	case "invitation-accepted":
		return "InvitationAccepted"
	case "systemd-start":
		return "SystemdCompleted.start"
	case "systemd-stop":
		return "SystemdCompleted.stop"
	case "systemd-restart":
		return "SystemdCompleted.restart"
	case "zone-notify":
		return "BindTransferQueued.notify"
	case "zone-refresh":
		return "BindTransferQueued.refresh"
	case "zone-retransfer":
		return "BindTransferQueued.retransfer"
	case "zone-reload":
		return "BindTransferQueued.reload"
	case "zone-dnssec-accepted":
		return "BindDNSSECOperationAccepted"
	case "zone-dnssec-unconfirmed":
		return "BindDNSSECOperationUnconfirmed"
	default:
		return ""
	}
}
