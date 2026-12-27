package http

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

const (
	draftApplyTimeout = 90 * time.Second
	draftReplyTimeout = draftApplyTimeout + bind.DraftLiveActivationTimeout + 10*time.Second
)

var draftActivateAccess = endpoint{
	rule:   access.Rule{Permission: access.Operate, Object: access.Object{Kind: access.Zones}},
	action: journal.ActivateDraft, maxBody: 4096,
}

func (h *handler) draftOwner(r *http.Request, kind access.Kind) string {
	return h.csrfToken(string(kind)+"-draft", requestIdentity(r).session)
}

func (h *handler) activateDraft(w http.ResponseWriter, r *http.Request) {
	h.applyConfirmedDraft(w, r, access.Zones)
}

func (h *handler) applyConfirmedDraft(w http.ResponseWriter, r *http.Request, kind access.Kind) {
	actor := requestIdentity(r).user.ID
	target := access.Object{Kind: kind}
	data := pages.DraftPageData{BackURL: "/zones", Configuration: kind == access.Configuration}
	action := journal.ActivateDraft
	if data.Configuration {
		data.BackURL = layouts.ConfigurationPath
		action = journal.ActivateConfigurationDraft
	}
	if !h.grants.Allows(requestIdentity(r).user, access.Rule{Permission: access.Edit, Object: target}) {
		h.audit(r, actor, target, action, journal.Forbidden)
		h.requestError(w, r, http.StatusForbidden, "AccessDenied")
		return
	}
	if !datastar.FormContentType(r) || r.ParseForm() != nil || r.URL.RawQuery != "" ||
		!validDraftConfirmation(r) {
		h.audit(r, actor, target, action, journal.InvalidInput)
		data.Problem.Message = "BindDraftInvalid"
		h.draftResponse(w, r, http.StatusBadRequest, "BindDraftResult", data)
		return
	}
	entry, ok := h.drafts.take(h.draftOwner(r, kind), r.PostForm.Get("draft"))
	if !ok {
		h.audit(r, actor, target, action, journal.InvalidInput)
		data.Problem.Message = "BindDraftConfirmationExpired"
		h.draftResponse(w, r, http.StatusConflict, "BindDraftResult", data)
		return
	}
	preview := entry.draft.Preview()
	target = draftTarget(target, &preview)
	if data.Configuration {
		target.ID = preview.ConfigPath
	}
	data.BackURL = entry.back

	// Leave room for validation, activation, recovery and the audit record.
	// Retain the server's ordinary write deadline on the other routes.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(draftReplyTimeout))
	// Complete the bounded transaction if the browser disconnects during apply.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), draftApplyTimeout)
	defer cancel()
	applied, err := h.bind.ActivateDraft(ctx, entry.draft)
	status, outcome := http.StatusOK, journal.Succeeded
	data.TransactionID = applied.TransactionID
	data.Activation = applied.Activation
	data.DNSUpdate = applied.DNSUpdate
	if preview.RRsetDiff != nil {
		data.ZoneURL = zoneDetailPath(preview.Zones[0].ID, "primary")
	}
	switch {
	case applied.TransactionID == "" && errors.Is(err, bind.ErrDraftConflict):
		status, outcome = http.StatusConflict, journal.Failed
		data.Problem.Message = "BindDraftStale"
		if data.Configuration {
			data.Problem.Message = "BindConfigurationSourceStale"
		} else if preview.RRsetDiff != nil {
			data.Problem.Message = "BindDynamicStale"
		}
		if current := applied.Conflict; current != nil {
			data.Preview = current
			h.filterDraftDiagnostics(r, current.Validation)
			if refreshed := applied.ConflictDraft(); refreshed != nil {
				h.offerDraft(r, &data, refreshed)
			}
		}
	case err != nil:
		status, outcome = http.StatusUnprocessableEntity, journal.Failed
		if errors.Is(err, bind.ErrDynamicUnconfirmed) {
			outcome = journal.Unconfirmed
		}
		data.Problem = h.draftProblem(r, err, "BindDraftActivationFailed")
		if applied.Activation == nil {
			errors.As(err, &data.Failure)
		}
		if len(applied.Validation.Checks) > 0 {
			h.filterDraftDiagnostics(r, applied.Validation)
			preview.Validation = applied.Validation
			data.Preview = &preview
		}
	default:
		if len(applied.Validation.Checks) > 0 {
			h.filterDraftDiagnostics(r, applied.Validation)
			data.Preview = &bind.DraftPreview{Validation: applied.Validation}
		}
		if len(preview.Zones) == 1 {
			zone := preview.Zones[0]
			switch {
			case zone.Declaration.IsRemoval():
				data.BackURL = "/zones"
			case zone.Declaration.IsClassic():
				data.ZoneURL = zoneDetailPath(zone.ID, string(zone.Kind))
			case zone.Declaration.IsSecondary():
				data.ZoneURL = zoneDetailPath(zone.ID, "secondary")
			default:
				data.ZoneURL = zoneDetailPath(zone.ID, "primary")
			}
		}
	}
	h.audit(r.WithContext(context.WithoutCancel(r.Context())), actor, target, action, outcome)
	h.draftResponse(w, r, status, "BindDraftResult", data)
}

func validDraftConfirmation(r *http.Request) bool {
	token := r.PostForm.Get("draft")
	if token == "" || !validBindQuery(token, 64) {
		return false
	}
	for name, values := range r.PostForm {
		if (name != "draft" && name != csrfField) || len(values) != 1 {
			return false
		}
	}
	return true
}
