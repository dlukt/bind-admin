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

const draftPreviewPath = "/zones/preview"

var draftPreviewAccess = endpoint{
	rule:   access.Rule{Permission: access.Edit, Object: access.Object{Kind: access.Zones}},
	action: journal.PreviewDraft, maxBody: 1 << 20,
}

func (h *handler) previewDraft(w http.ResponseWriter, r *http.Request) {
	var preview bind.DraftPreview
	var problem pages.BindProblem
	status, result := http.StatusOK, journal.Succeeded
	switch changes, err := draftRequest(r); {
	case err != nil:
		status, result = http.StatusBadRequest, journal.InvalidInput
		problem.Message = "BindDraftInvalid"
	case h.bind == nil:
		status, result = http.StatusServiceUnavailable, journal.Failed
		problem.Message = "BindConfigurationUnavailable"
	default:
		draft, err := h.bind.ProposeDraft(r.Context(), changes...)
		if err != nil {
			status, result = http.StatusUnprocessableEntity, journal.Failed
			problem = h.draftProblem(r, err, "BindDraftFailed")
		} else {
			preview = draft.Preview()
			if len(preview.Files) != 0 {
				preview.Validation, err = h.bind.ValidateDraft(r.Context(), draft)
				if err != nil {
					problem = h.draftProblem(r, err, "BindDraftValidationFailed")
				}
				if err != nil || !preview.Validation.Passed() {
					status, result = http.StatusUnprocessableEntity, journal.Failed
				}
				for _, check := range preview.Validation.Checks {
					for i := range check.Diagnostics {
						source := &check.Diagnostics[i].Source
						if !h.readBindObject(r, access.Configuration, source.File) {
							*source = bind.Source{}
						}
					}
				}
			}
		}
	}
	h.audit(r, requestIdentity(r).user.ID, draftPreviewAccess.rule.Object, draftPreviewAccess.action, result)
	section := layouts.ZonesSection()
	section.Title = "BindDraftPreview"
	page := h.applicationPage(r, section, status, "")
	if datastar.IsRequest(r) {
		w.Header().Set("Vary", "Accept-Language, Cookie, Datastar-Request")
		w.Header().Set("Content-Language", page.Locale.Language)
		// The Datastar client applies HTML patches from a 200 response.
		_ = datastar.WritePatch(w, r, http.StatusOK, pages.DraftPreviewID, pages.DraftPreviewResult(page.Locale, preview, problem))
		return
	}
	_ = renderDocument(w, r, page.Locale, status, pages.DraftPreview(page, preview, problem))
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
		{bind.ErrDraftConflict, "BindDraftConflict"},
		{bind.ErrDraftLimit, "BindDraftLimit"},
		{bind.ErrMasterLimit, "BindDraftLimit"},
		{bind.ErrZoneExists, "BindDraftZoneExists"},
		{bind.ErrZoneNotFound, "BindZoneNotFound"},
		{bind.ErrNotStaticPrimary, "BindDraftStaticOnly"},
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
