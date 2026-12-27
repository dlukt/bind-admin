package http

import (
	"crypto/hmac"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

var (
	configurationObject         = access.Object{Kind: access.Configuration}
	editConfiguration           = access.Rule{Permission: access.Edit, Object: configurationObject}
	configurationActivateAccess = endpoint{
		rule:   access.Rule{Permission: access.Operate, Object: configurationObject},
		action: journal.ActivateConfigurationDraft, maxBody: 4096,
	}
)

func (h *handler) registerConfigurationSource(mux *http.ServeMux) {
	h.registerConfigurationSettings(mux)
	mux.HandleFunc("GET "+layouts.ConfigurationSourcePath, h.authorize(endpoint{
		rule: editConfiguration, action: journal.ViewPage,
	}, h.showConfigurationSource))
	mux.HandleFunc("POST "+layouts.ConfigurationPreviewPath, h.authorize(endpoint{
		rule: editConfiguration, action: journal.PreviewConfigurationDraft, maxBody: zoneFormLimit,
	}, h.previewConfigurationSource))
	mux.HandleFunc("POST "+layouts.ConfigurationActivatePath, h.authorize(configurationActivateAccess, func(w http.ResponseWriter, r *http.Request) {
		h.applyConfirmedDraft(w, r, access.Configuration)
	}))
}

func configurationSourceURL(path string) string {
	return bindPath(layouts.ConfigurationSourcePath, "file", path)
}

func validConfigurationSourcePath(path string) bool {
	return filepath.IsAbs(path) && validBindQuery(path, 4096)
}

func (h *handler) showConfigurationSource(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	name := query.Get("file")
	data := pages.ConfigurationSourceData{}
	actor := requestIdentity(r).user.ID
	target := configurationObject
	status, outcome := http.StatusOK, journal.Succeeded
	switch {
	case err != nil || len(query) != 1 || len(query["file"]) != 1 || !validConfigurationSourcePath(name):
		status, outcome = http.StatusBadRequest, journal.InvalidInput
		data.Problem.Message = "BindConfigurationSourceTarget"
	case h.bind == nil:
		status, outcome = http.StatusServiceUnavailable, journal.Failed
		data.Problem.Message = "BindConfigurationUnavailable"
	default:
		source, err := h.bind.ReadConfigSource(r.Context(), name)
		switch {
		case errors.Is(err, bind.ErrConfigSourceTarget):
			status, outcome = http.StatusNotFound, journal.Failed
		case errors.Is(err, bind.ErrOutsideRoots), errors.Is(err, fs.ErrPermission):
			status, outcome = http.StatusForbidden, journal.Forbidden
		case err != nil:
			status, outcome = http.StatusUnprocessableEntity, journal.Failed
		default:
			target.ID = source.Path
			data.Path, data.Text, data.Revision = source.Path, source.Text, h.configurationRevision(r, source)
		}
		if err != nil {
			data.Problem = h.draftProblem(r, err, "BindConfigurationUnavailable")
		}
	}
	section := layouts.ConfigurationSection()
	section.Title = "BindConfigurationSource"
	page := h.applicationPage(r, section, status, "")
	if data.Path != "" {
		page.Canonical = h.base.String() + configurationSourceURL(data.Path)
	}
	h.audit(r, actor, target, journal.ViewPage, outcome)
	_ = renderDocument(w, r, page.Locale, status, pages.ConfigurationSource(page, data))
}

func (h *handler) previewConfigurationSource(w http.ResponseWriter, r *http.Request) {
	data := pages.DraftPageData{BackURL: layouts.ConfigurationPath, Configuration: true}
	target := configurationObject
	inputErr := configSourceForm(r)
	var source *bind.ConfigSource
	var sourceErr error
	if inputErr == nil && h.bind != nil {
		source, sourceErr = h.bind.ReadConfigSource(r.Context(), r.PostForm.Get("file"))
		if sourceErr == nil {
			target.ID = source.Path
			data.BackURL = configurationSourceURL(source.Path)
			expected := h.configurationRevision(r, source)
			if !hmac.Equal([]byte(r.PostForm.Get("revision")), []byte(expected)) {
				sourceErr = bind.ErrDraftConflict
			}
		}
	}
	h.reviewDraft(w, r, data, target, inputErr, func() (*bind.Draft, error) {
		if sourceErr != nil {
			return nil, sourceErr
		}
		return h.bind.ProposeConfigDraft(r.Context(), source, r.PostForm.Get("source"))
	})
}

func configSourceForm(r *http.Request) error {
	if !datastar.FormContentType(r) || r.ParseForm() != nil || r.URL.RawQuery != "" {
		return bind.ErrDraftChange
	}
	for name, values := range r.PostForm {
		if len(values) != 1 {
			return bind.ErrDraftChange
		}
		switch name {
		case "file", "revision", "source", csrfField:
		default:
			return bind.ErrDraftChange
		}
	}
	if !r.PostForm.Has("source") || !validConfigurationSourcePath(r.PostForm.Get("file")) ||
		r.PostForm.Get("revision") == "" || !validBindQuery(r.PostForm.Get("revision"), 64) {
		return bind.ErrDraftChange
	}
	return nil
}

func (h *handler) configurationRevision(r *http.Request, source *bind.ConfigSource) string {
	purpose := "configuration-source\x00" + source.Path + "\x00" + string(source.Digest[:])
	return h.csrfToken(purpose, requestIdentity(r).session)
}
