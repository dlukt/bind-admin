package http

import (
	"crypto/hmac"
	"net/http"
	"net/url"
	"strconv"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) registerConfigurationSettings(mux *http.ServeMux) {
	mux.HandleFunc("GET "+layouts.ConfigurationSettingsPath, h.authorize(endpoint{
		rule: editConfiguration, action: journal.ViewPage,
	}, h.showConfigurationSettings))
	mux.HandleFunc("POST "+layouts.ConfigurationSettingsPreviewPath, h.authorize(endpoint{
		rule: editConfiguration, action: journal.PreviewConfigurationDraft, maxBody: zoneFormLimit,
	}, h.previewConfigurationSetting))
}

func (h *handler) showConfigurationSettings(w http.ResponseWriter, r *http.Request) {
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	scope, index, inputErr := configSettingSelection(query)
	data := pages.ConfigurationSettingsData{Scope: scope, Index: index}
	target := configurationObject
	status, result := http.StatusOK, journal.Succeeded
	switch {
	case parseErr != nil || inputErr != nil:
		status, result = http.StatusBadRequest, journal.InvalidInput
		data.Problem.Message = "BindConfigurationSettingTarget"
	case h.bind == nil:
		status, result = http.StatusServiceUnavailable, journal.Failed
		data.Problem.Message = "BindConfigurationUnavailable"
	default:
		settings, err := h.bind.ConfigSettings(r.Context())
		if err != nil {
			status, result = http.StatusUnprocessableEntity, journal.Failed
			data.Problem = h.draftProblem(r, err, "BindConfigurationUnavailable")
			break
		}
		if scope < len(settings.Scopes) {
			// These scopes have one form. Open it directly from the picker.
			kind := settings.Scopes[scope].Kind
			if index < 0 && (kind == bind.ConfigACLScope || kind == bind.ConfigNewACLScope || kind == bind.ConfigNewViewScope || kind == bind.ConfigNewTLSScope) {
				index = 0
			}
		}
		row, found := settings.Setting(scope, index)
		if scope >= len(settings.Scopes) || (index >= 0 && !found) {
			status, result = http.StatusNotFound, journal.InvalidInput
			data.Problem.Message = "BindConfigurationSettingTarget"
			break
		}
		data.Settings, data.Index = settings, index
		target.ID = settings.Scopes[scope].Source.File
		if found {
			target.ID = row.Source.File
			data.Row = &row
			if row.SourceEditor && validConfigurationSourcePath(row.Source.File) {
				data.SourceURL = configurationSourceURL(row.Source.File)
			}
			if row.Editable {
				source, err := settings.ReadSource(scope, index)
				if err != nil {
					status, result = http.StatusUnprocessableEntity, journal.Failed
					data.Problem = h.draftProblem(r, err, "BindConfigurationSettingTarget")
				} else {
					data.Revision = h.configSettingRevision(r, settings, source, scope, index)
				}
			}
		}
	}
	section := layouts.ConfigurationSection()
	section.Title = "BindConfigurationSettings"
	page := h.applicationPage(r, section, status, "")
	if data.Settings != nil {
		page.Canonical = h.base.String() + layouts.ConfigurationSettingsURL(scope, index)
	}
	h.audit(r, requestIdentity(r).user.ID, target, journal.ViewPage, result)
	_ = renderDocument(w, r, page.Locale, status, pages.ConfigurationSettings(page, data))
}

func (h *handler) previewConfigurationSetting(w http.ResponseWriter, r *http.Request) {
	data := pages.DraftPageData{BackURL: layouts.ConfigurationSettingsPath, Configuration: true}
	target := configurationObject
	scope, index, input, inputErr := configurationSettingForm(r)
	var settings *bind.ConfigSettings
	var source *bind.ConfigSource
	var sourceErr error
	if inputErr == nil && h.bind != nil {
		data.BackURL = layouts.ConfigurationSettingsURL(scope, -1)
		settings, sourceErr = h.bind.ConfigSettings(r.Context())
		if sourceErr == nil {
			source, sourceErr = settings.ReadSource(scope, index)
		}
		if sourceErr == nil {
			target.ID = source.Path
			expected := h.configSettingRevision(r, settings, source, scope, index)
			if hmac.Equal([]byte(r.PostForm.Get("revision")), []byte(expected)) {
				kind := settings.Scopes[scope].Kind
				switch {
				case (input.Remove && kind == bind.ConfigACLScope) || kind == bind.ConfigNewViewScope || kind == bind.ConfigNewTLSScope:
					data.BackURL = layouts.ConfigurationSettingsPath
				case kind == bind.ConfigDNSSECPolicyScope || kind == bind.ConfigTrustAnchorsScope ||
					settings.Scopes[scope].Settings[index].Name == "trust-anchors":
					// Adding a repeatable block can move both its row and the insertion row.
				case !input.Remove && settings.Scopes[scope].Settings[index].Format != bind.ConfigReferenceSetting:
					data.BackURL = layouts.ConfigurationSettingsURL(scope, index)
				}
			} else {
				sourceErr = bind.ErrDraftConflict
			}
		}
	}
	h.reviewDraft(w, r, data, target, inputErr, func() (*bind.Draft, error) {
		if sourceErr != nil {
			return nil, sourceErr
		}
		return settings.ProposeDraft(r.Context(), source, scope, index, input)
	})
}

func configSettingSelection(query url.Values) (scope, index int, err error) {
	index = -1
	for name, values := range query {
		if len(values) != 1 || (name != "scope" && name != "setting") {
			return 0, -1, bind.ErrDraftChange
		}
		value, err := strconv.Atoi(values[0])
		if err != nil || value < 0 || strconv.Itoa(value) != values[0] {
			return 0, -1, bind.ErrDraftChange
		}
		if name == "scope" {
			scope = value
		} else {
			index = value
		}
	}
	return scope, index, nil
}

func configurationSettingForm(r *http.Request) (int, int, bind.ConfigSettingInput, error) {
	if !datastar.FormContentType(r) || r.ParseForm() != nil || r.URL.RawQuery != "" {
		return 0, -1, bind.ConfigSettingInput{}, bind.ErrDraftChange
	}
	selection := url.Values{}
	input := bind.ConfigSettingInput{}
	fields := map[string]*string{
		"value": &input.Value, "name": &input.Name, "class": &input.Class, "port": &input.Port,
		"proxy": &input.Proxy, "tls": &input.TLS, "http": &input.HTTP, "entries": &input.Entries,
		"transport": &input.Transport, "destination": &input.Log.Destination, "log-file": &input.Log.File,
		"log-facility": &input.Log.Facility, "log-rotation": &input.Log.Rotation, "log-severity": &input.Log.Severity,
	}
	for name, values := range r.PostForm {
		if len(values) != 1 {
			return 0, -1, input, bind.ErrDraftChange
		}
		value := values[0]
		switch name {
		case "scope", "setting":
			selection[name] = values
		case "remove":
			if value != "yes" {
				return 0, -1, input, bind.ErrDraftChange
			}
			input.Remove = true
		case "revision", csrfField:
		default:
			field := fields[name]
			if field == nil || (name != "entries" && !validBindQuery(value, bind.ConfigSettingValueLimit)) {
				return 0, -1, input, bind.ErrDraftChange
			}
			*field = value
		}
	}
	scope, index, err := configSettingSelection(selection)
	if err != nil || len(selection) != 2 || !validBindQuery(r.PostForm.Get("revision"), 64) || r.PostForm.Get("revision") == "" {
		return 0, -1, input, bind.ErrDraftChange
	}
	return scope, index, input, nil
}

func (h *handler) configSettingRevision(r *http.Request, settings *bind.ConfigSettings, source *bind.ConfigSource, scope, index int) string {
	row, _ := settings.Setting(scope, index)
	purpose := "configuration-setting\x00" + source.Path + "\x00" + string(source.Digest[:]) + "\x00" +
		layouts.ConfigurationSettingsURL(scope, index) + "\x00" + settings.Scopes[scope].Kind + "\x00" + row.Name + "\x00" +
		strconv.Itoa(row.Source.Offset) + "\x00" + strconv.Itoa(row.Source.End) + "\x00" +
		settings.Version + "\x00" + strconv.FormatBool(settings.HTTP) + "\x00" + strconv.FormatBool(settings.Statistics)
	return h.csrfToken(purpose, requestIdentity(r).session)
}
