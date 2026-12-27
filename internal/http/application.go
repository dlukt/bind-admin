package http

import (
	"bytes"
	"net/http"
	"strings"

	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/components/sidebar"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/localize"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

var (
	sectionAccess = map[string]access.Rule{
		"/":                        {Permission: access.Read, Object: access.Object{Kind: access.Overview}},
		"/configuration":           {Permission: access.Read, Object: access.Object{Kind: access.Configuration}},
		"/zones":                   {Permission: access.Read, Object: access.Object{Kind: access.Zones}},
		layouts.OperationsPath:     {Permission: access.Read, Object: access.Object{Kind: access.Operations}},
		layouts.AdministrationPath: {Permission: access.ManageAccounts, Object: access.Object{Kind: access.Administration}},
		layouts.JournalPath:        {Permission: access.ReadJournal, Object: access.Object{Kind: access.Journal}},
	}
	sessionObject     = access.Object{Kind: access.Session}
	preferencesObject = access.Object{Kind: access.Preferences}
)

func (h *handler) registerApplication(mux *http.ServeMux) {
	for _, section := range layouts.Sections() {
		path := section.Path
		if path == "/" {
			path = "/{$}"
		}
		mux.HandleFunc("GET "+path, h.authorize(endpoint{
			rule: sectionAccess[section.Path], action: journal.ViewPage,
		}, h.sectionPage(section)))
	}

	mux.HandleFunc("GET "+layouts.ZoneDetailPath, h.authorize(endpoint{
		rule: sectionAccess["/zones"], action: journal.ViewPage,
	}, h.zoneDetail))
	mux.HandleFunc("GET "+layouts.ZoneDSExportPath, h.authorize(endpoint{
		rule: sectionAccess["/zones"], action: journal.ExportDS,
	}, h.exportZoneDS))
	h.registerZoneWorkflow(mux)
	h.registerZoneTransfers(mux)
	h.registerZoneDNSSECOperations(mux)
	h.registerCatalogZones(mux)
	h.registerConfigurationSource(mux)
	h.registerAdministration(mux)
	h.registerSystemd(mux)
	h.registerOperations(mux)

	login := endpoint{
		rule: access.Rule{Object: sessionObject}, action: journal.SignIn,
		anonymousCSRF: loginPurpose, maxBody: 8192,
	}
	mux.HandleFunc("GET /login", h.authorize(login, h.showLogin))
	mux.HandleFunc("POST /login", h.authorize(login, h.login))
	mux.HandleFunc("POST /logout", h.authorize(endpoint{
		rule:   access.Rule{Permission: access.UseOwnSession, Object: sessionObject},
		action: journal.SignOut, maxBody: 1024,
	}, h.logout))
	mux.HandleFunc("POST /preferences", h.authorize(endpoint{
		rule:   access.Rule{Permission: access.SetOwnPreferences, Object: preferencesObject},
		action: journal.UpdatePreference, maxBody: 4096,
	}, h.savePreferences))
}

func (h *handler) visibleSections(r *http.Request) []layouts.Section {
	user := requestIdentity(r).user
	var visible []layouts.Section
	for _, section := range layouts.Sections() {
		if h.grants.Allows(user, sectionAccess[section.Path]) {
			visible = append(visible, section)
		}
	}
	return visible
}

func (h *handler) sectionPage(section layouts.Section) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.renderSection(w, r, section, http.StatusOK, h.takeNotice(w, r, section.Path))
	}
}

func (h *handler) renderSection(
	w http.ResponseWriter, r *http.Request, section layouts.Section, status int, message string,
) {
	page := h.applicationPage(r, section, status, message)
	switch section.Path {
	case "/", layouts.OperationsPath:
		h.renderService(w, r, page, status, pages.OperationResult{})
	case "/configuration":
		h.renderConfiguration(w, r, page, status)
	case "/zones":
		h.renderZones(w, r, page, status)
	case layouts.AdministrationPath:
		h.renderAdministration(w, r, page, status, pages.UserForm{})
	case layouts.JournalPath:
		h.renderJournal(w, r, page, status)
	}
}

func (h *handler) applicationPage(r *http.Request, section layouts.Section, status int, message string) layouts.ApplicationPage {
	locale := h.requestLocale(r)
	return layouts.ApplicationPage{
		Canonical:        h.canonical(section.Path),
		Locale:           locale,
		Section:          section,
		Sections:         h.visibleSections(r),
		Theme:            requestTheme(r),
		SidebarCollapsed: cookieValue(r, sidebar.StateCookieName) == "false",
		Message:          message,
		MessageIsError:   status >= http.StatusBadRequest,
		CSRF:             h.csrfToken("session", requestIdentity(r).session),
		AccountAction:    layouts.SignOutAction(locale),
	}
}

func (h *handler) requestLocale(r *http.Request) localize.Locale {
	return h.catalog.Resolve(cookieValue(r, languageCookie), strings.Join(r.Header.Values("Accept-Language"), ","))
}

func (h *handler) requestError(w http.ResponseWriter, r *http.Request, status int, message string) {
	locale := h.requestLocale(r)
	if datastar.IsRequest(r) {
		w.Header().Set("Content-Language", locale.Language)
		http.Error(w, locale.Text(message), status)
		return
	}
	document := layouts.Document{
		Title: locale.Text(message) + " · BIND Admin", Canonical: h.canonical("/"),
		Language: locale.Language, Theme: requestTheme(r),
	}
	_ = renderDocument(w, r, locale, status, pages.RequestError(document, locale, message))
}

func renderDocument(w http.ResponseWriter, r *http.Request, locale localize.Locale, status int, content templ.Component) error {
	w.Header().Set("Vary", "Accept-Language, Cookie, Datastar-Request")
	w.Header().Set("Content-Language", locale.Language)
	var body bytes.Buffer
	if err := content.Render(r.Context(), &body); err != nil {
		http.Error(w, locale.Text("PageRenderFailed"), http.StatusInternalServerError)
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, err := body.WriteTo(w)
	return err
}

func cookieValue(r *http.Request, name string) string {
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}
