package http

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

const draftPreviewPath = layouts.DraftPreviewPath

var draftPreviewAccess = endpoint{
	rule:   access.Rule{Permission: access.Edit, Object: access.Object{Kind: access.Zones}},
	action: journal.PreviewDraft, maxBody: zoneFormLimit,
}

func (h *handler) previewDraft(w http.ResponseWriter, r *http.Request) {
	changes, back, err := draftInput(r)
	data := pages.DraftPageData{BackURL: back}
	if len(changes) == 1 {
		data.Zone = changes[0].Zone
	}
	h.reviewDraft(w, r, data, draftPreviewAccess.rule.Object, err, func() (*bind.Draft, error) {
		return h.bind.ProposeDraft(r.Context(), changes...)
	})
}

func (h *handler) reviewDraft(
	w http.ResponseWriter, r *http.Request, data pages.DraftPageData, target access.Object,
	inputErr error, propose func() (*bind.Draft, error),
) {
	status, result := http.StatusOK, journal.Succeeded
	switch {
	case inputErr != nil:
		status, result = http.StatusBadRequest, journal.InvalidInput
		data.Problem = h.draftProblem(r, inputErr, "BindDraftInvalid")
	case h.bind == nil:
		status, result = http.StatusServiceUnavailable, journal.Failed
		data.Problem.Message = "BindConfigurationUnavailable"
	default:
		draft, err := propose()
		if err != nil {
			status, result = http.StatusUnprocessableEntity, journal.Failed
			data.Problem = h.draftProblem(r, err, "BindDraftFailed")
			switch {
			case data.Configuration && errors.Is(err, bind.ErrDraftConflict):
				status = http.StatusConflict
				data.Problem.Message = "BindConfigurationSourceStale"
			case data.Zone.Name != "" && errors.Is(err, bind.ErrSourceModeRequired):
				data.SourceURL = zoneSourcePath(data.Zone, data.Problem.Source.File, data.Problem.Source.Line)
			}
			break
		}
		preview := draft.Preview()
		data.Preview = &preview
		if preview.HasChanges() {
			preview.Validation, err = h.bind.ValidateDraft(r.Context(), draft)
			h.filterDraftDiagnostics(r, preview.Validation)
			if err != nil {
				data.Problem = h.draftProblem(r, err, "BindDraftValidationFailed")
			}
			if err != nil || !preview.Validation.Passed() {
				status, result = http.StatusUnprocessableEntity, journal.Failed
			} else {
				h.offerDraft(r, &data, draft)
			}
		}
	}
	action := journal.PreviewDraft
	if data.Configuration {
		action = journal.PreviewConfigurationDraft
	}
	h.audit(r, requestIdentity(r).user.ID, draftTarget(target, data.Preview), action, result)
	h.draftResponse(w, r, status, "BindDraftPreview", data)
}

func draftInput(r *http.Request) ([]bind.DraftChange, string, error) {
	if datastar.FormContentType(r) {
		if err := r.ParseForm(); err != nil {
			return nil, "/zones", bind.ErrDraftChange
		}
		if r.PostForm.Has("editor") {
			return browserDraftChanges(r.PostForm)
		}
	}
	changes, err := draftRequest(r)
	return changes, "/zones", err
}

func (h *handler) offerDraft(r *http.Request, data *pages.DraftPageData, draft *bind.Draft) {
	rule := draftActivateAccess.rule
	if data.Configuration {
		rule = configurationActivateAccess.rule
	}
	if !h.grants.Allows(requestIdentity(r).user, rule) {
		return
	}
	data.Confirmation = h.drafts.put(h.draftOwner(r, rule.Object.Kind), data.BackURL, draft)
	if data.Confirmation == "" {
		data.Problem.Message = "BindDraftLimit"
	}
}

func (h *handler) draftResponse(w http.ResponseWriter, r *http.Request, status int, title string, data pages.DraftPageData) {
	section := layouts.ZonesSection()
	if data.Configuration {
		section = layouts.ConfigurationSection()
	}
	section.Title = title
	page := h.applicationPage(r, section, status, "")
	data.CSRF = page.CSRF
	if datastar.IsRequest(r) {
		w.Header().Set("Content-Language", page.Locale.Language)
		// The Datastar client applies HTML patches from a 200 response.
		_ = datastar.WritePatch(w, r, http.StatusOK, pages.DraftPreviewID, pages.DraftPreviewResult(page.Locale, data))
		return
	}
	_ = renderDocument(w, r, page.Locale, status, pages.DraftPreview(page, data))
}

func (h *handler) filterDraftDiagnostics(r *http.Request, validation bind.DraftValidation) {
	for _, check := range validation.Checks {
		for i := range check.Diagnostics {
			source := &check.Diagnostics[i].Source
			if !h.readBindObject(r, access.Configuration, source.File) {
				*source = bind.Source{}
			}
		}
	}
}

func draftTarget(target access.Object, preview *bind.DraftPreview) access.Object {
	if target.Kind == access.Zones && preview != nil && len(preview.Zones) == 1 {
		target.ID = preview.Zones[0].ID.GrantID()
	}
	return target
}

func draftRequest(r *http.Request) ([]bind.DraftChange, error) {
	var body struct {
		Changes []bind.DraftChange `json:"changes"`
	}
	if datastar.FormContentType(r) {
		if err := r.ParseForm(); err != nil || len(r.PostForm["changes"]) != 1 {
			return nil, bind.ErrDraftChange
		}
		if err := decodeDraft(strings.NewReader(r.PostForm.Get("changes")), &body.Changes); err != nil {
			return nil, err
		}
	} else {
		format, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || format != "application/json" {
			return nil, bind.ErrDraftChange
		}
		if err := decodeDraft(r.Body, &body); err != nil {
			return nil, err
		}
	}
	if len(body.Changes) == 0 {
		return nil, bind.ErrDraftChange
	}
	return body.Changes, nil
}

func decodeDraft(body io.Reader, target any) error {
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return bind.ErrDraftChange
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return bind.ErrDraftChange
	}
	return nil
}

// Draft diagnostics are assembled from known messages and source positions.
// A process error, decoder error or parser message can contain raw input.
func (h *handler) draftProblem(r *http.Request, err error, fallback string) pages.BindProblem {
	messages := []struct {
		err     error
		message string
	}{
		{bind.ErrDraftChange, "BindDraftInvalid"},
		{bind.ErrConfigSourceTarget, "BindConfigurationSourceTarget"},
		{bind.ErrConfigSourceText, "BindConfigurationSourceText"},
		{bind.ErrConfigSourceMasked, "BindConfigurationSourceMasked"},
		{bind.ErrConfigSettingTarget, "BindConfigurationSettingTarget"},
		{bind.ErrConfigSettingValue, "BindConfigurationSettingValue"},
		{bind.ErrConfigSettingReference, "BindConfigurationSettingReference"},
		{bind.ErrConfigSettingCredentials, "BindConfigurationSettingCredentials"},
		{errMasterHost, "BindZoneMasterHostInvalid"},
		{errMasterAddress, "BindZoneMasterAddressInvalid"},
		{bind.ErrDraftDNSTarget, "BindDraftDNSTarget"},
		{bind.ErrDynamicDraft, "BindDynamicDraft"},
		{bind.ErrNotDynamicPrimary, "BindDynamicTarget"},
		{bind.ErrDynamicKey, "BindDynamicKey"},
		{bind.ErrDynamicKeyScope, "BindDynamicKeyScope"},
		{bind.ErrDynamicTransfer, "BindDynamicTransfer"},
		{bind.ErrDynamicView, "BindDynamicView"},
		{bind.ErrDynamicRecord, "BindDynamicRecord"},
		{bind.ErrInlineSigningRecord, "BindInlineSigningRecord"},
		{bind.ErrInlineSigningSource, "BindInlineSigningSourceUnavailable"},
		{bind.ErrZoneStatusChanged, "BindZoneStatusChanged"},
		{bind.ErrDynamicRejected, "BindDynamicRejected"},
		{bind.ErrDynamicUnconfirmed, "BindDynamicUnconfirmed"},
		{bind.ErrFileTransactionPending, "BindDraftPendingRecovery"},
		{bind.ErrMasterSourceStale, "BindMasterSourceStale"},
		{bind.ErrDraftConflict, "BindDraftConflict"},
		{bind.ErrDraftLimit, "BindDraftLimit"},
		{bind.ErrDraftValidation, "BindDraftValidationFailed"},
		{bind.ErrMasterLimit, "BindDraftLimit"},
		{bind.ErrMasterSourceTarget, "BindMasterSourceUnavailable"},
		{bind.ErrMasterSourceMask, "BindMasterSourceMask"},
		{bind.ErrRRsetField, "BindRRsetFieldInvalid"},
		{bind.ErrZoneExists, "BindDraftZoneExists"},
		{bind.ErrZoneNotFound, "BindZoneNotFound"},
		{bind.ErrNotStaticPrimary, "BindDraftStaticOnly"},
		{bind.ErrSecondaryReadOnly, "BindSecondaryPrimaryNotice"},
		{bind.ErrSecondaryPrimaries, "BindSecondaryPrimariesInvalid"},
		{bind.ErrSecondaryFileMissing, "BindSecondaryNoFile"},
		{errSecondaryCopyMissing, "BindSecondaryCopyMissing"},
		{bind.ErrClassicZoneOption, "BindClassicInvalidSetting"},
		{bind.ErrSecondaryFile, "BindSecondaryFileInvalid"},
		{bind.ErrZoneEditTarget, "BindDraftConfigTarget"},
		{bind.ErrZoneReferenced, "BindDraftZoneReferenced"},
		{bind.ErrSourceModeRequired, "BindDraftSourceMode"},
		{bind.ErrMasterSyntax, "BindDraftMasterSyntax"},
		{bind.ErrMasterCycle, "BindDraftMasterSyntax"},
		{bind.ErrRRsetChange, "BindDraftRRset"},
		{bind.ErrRRsetTTL, "BindDraftTTL"},
		{bind.ErrRRsetCNAME, "BindDraftCNAME"},
		{bind.ErrApexSOA, "BindDraftSOA"},
		{bind.ErrDraftSerialOrder, "BindDraftSerialOrder"},
		{bind.ErrDraftSerialUnavailable, "BindDraftSerialUnavailable"},
		{bind.ErrApexNS, "BindDraftNS"},
		{bind.ErrZoneMembership, "BindDraftMembership"},
		{bind.ErrZoneClass, "BindDraftClass"},
	}
	problem := pages.BindProblem{Message: bindProblemMessage(err, fallback)}
	for _, entry := range messages {
		if errors.Is(err, entry.err) {
			problem.Message = entry.message
			break
		}
	}
	var field *bind.RRsetFieldError
	if errors.As(err, &field) {
		problem.Field = "BindRRsetField." + field.Field
	}
	var config *bind.ConfigError
	var master *bind.MasterFileError
	var sourceMode *bind.SourceModeError
	var source bind.Source
	switch {
	case errors.As(err, &config):
		source = config.Source
		if config.HasSyntaxProblem() {
			problem.Message = "BindConfigurationSyntax"
		}
	case errors.As(err, &master):
		source = master.Source
	case errors.As(err, &sourceMode):
		source = sourceMode.Source
	}
	if filepath.IsAbs(source.File) && h.readBindObject(r, access.Configuration, source.File) {
		// A failed open can report an untrusted path. Only an approved,
		// resolved source can accompany the localized diagnostic.
		if file, resolved, err := h.bind.OpenRead("", source.File); err == nil {
			file.Close()
			source.File = resolved
			problem.Source = source
		}
	}
	return problem
}
