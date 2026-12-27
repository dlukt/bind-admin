package http

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/namedzone"
)

func (h *handler) registerZoneDNSSECOperations(mux *http.ServeMux) {
	for _, route := range []struct {
		operation bind.DNSSECOperation
		audit     journal.Action
	}{
		{bind.DNSSECRollover, journal.DNSSECRollover},
		{bind.DNSSECDSPublished, journal.DNSSECDSPublished},
		{bind.DNSSECDSWithdrawn, journal.DNSSECDSWithdrawn},
		{bind.DNSSECStep, journal.DNSSECStep},
		{bind.DNSSECLoadKeys, journal.DNSSECLoadKeys},
	} {
		mux.HandleFunc("POST "+layouts.ZoneDNSSECOperationPath+string(route.operation), h.authorize(endpoint{
			rule:   access.Rule{Permission: access.Operate, Object: access.Object{Kind: access.Zones}},
			action: route.audit, maxBody: 32 << 10,
		}, h.zoneDNSSECOperation(route.operation, route.audit)))
	}
}

func (h *handler) zoneDNSSECOperation(operation bind.DNSSECOperation, action journal.Action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor := requestIdentity(r).user.ID
		target := access.Object{Kind: access.Zones}
		form, err := readDNSSECOperationForm(r, operation)
		if err != nil {
			h.audit(r, actor, target, action, journal.InvalidInput)
			h.requestError(w, r, http.StatusBadRequest, "BindOperationInput")
			return
		}
		if !h.canOperateZone(r, form.zone) {
			h.audit(r, actor, target, action, journal.Forbidden)
			h.requestError(w, r, http.StatusForbidden, "AccessDenied")
			return
		}
		if h.bind == nil {
			h.audit(r, actor, target, action, journal.Failed)
			h.requestError(w, r, http.StatusServiceUnavailable, "BindConfigurationUnavailable")
			return
		}

		// Finish the bounded operation and record the result if the client disconnects.
		ctx := context.WithoutCancel(r.Context())
		resolved, err := h.bind.ControlDNSSEC(ctx, form.zone, form.kind, form.policy, operation, form.key)
		r = r.WithContext(ctx)
		if resolved.Name != "" {
			target.ID = resolved.GrantID()
		}
		result, notice := journal.Succeeded, "zone-dnssec-accepted"
		switch {
		case errors.Is(err, bind.ErrDNSSECOperationUnconfirmed):
			result, notice = journal.Unconfirmed, "zone-dnssec-unconfirmed"
		case err != nil:
			h.audit(r, actor, target, action, journal.Failed)
			status, problem := dnssecOperationProblem(err)
			h.requestError(w, r, status, problem)
			return
		}
		h.audit(r, actor, target, action, result)
		path := zoneDetailPath(resolved, string(form.kind))
		h.setNotice(w, r, notice, path)
		http.Redirect(w, r, path, http.StatusSeeOther)
	}
}

type dnssecOperationForm struct {
	zone   bind.ZoneID
	kind   namedzone.ZoneType
	policy string
	key    bind.DNSSECKeyID
}

func readDNSSECOperationForm(r *http.Request, operation bind.DNSSECOperation) (dnssecOperationForm, error) {
	if r.URL.RawQuery != "" || !datastar.FormContentType(r) || r.ParseForm() != nil {
		return dnssecOperationForm{}, bind.ErrOperationInput
	}
	for name, values := range r.PostForm {
		switch name {
		case "name", "class", "view", "type", "policy", "confirm", csrfField:
			if len(values) == 1 {
				continue
			}
		case "key":
			if operation.NeedsKey() && len(values) == 1 {
				continue
			}
		}
		return dnssecOperationForm{}, bind.ErrOperationInput
	}
	name, class, view := r.PostForm.Get("name"), r.PostForm.Get("class"), r.PostForm.Get("view")
	kind, policy := r.PostForm.Get("type"), r.PostForm.Get("policy")
	if !validBindQuery(name, 1024) || !validBindQuery(view, 1024) || !validBindQuery(class, 16) ||
		!validBindQuery(kind, 64) || !validBindQuery(policy, bind.ConfigSettingValueLimit) ||
		name == "" || class == "" || view == "" || kind == "" || policy == "" || r.PostForm.Get("confirm") != "yes" {
		return dnssecOperationForm{}, bind.ErrOperationInput
	}
	id, err := bind.NewZoneID(view, class, name)
	if err != nil {
		return dnssecOperationForm{}, err
	}
	form := dnssecOperationForm{zone: id, kind: namedzone.ZoneType(kind), policy: policy}
	if operation.NeedsKey() {
		value := r.PostForm.Get("key")
		tag, algorithm, _ := strings.Cut(value, "/")
		parsedTag, tagErr := strconv.ParseUint(tag, 10, 16)
		parsedAlgorithm, algorithmErr := strconv.ParseUint(algorithm, 10, 8)
		form.key = bind.DNSSECKeyID{Tag: uint16(parsedTag), Algorithm: uint8(parsedAlgorithm)}
		if tagErr != nil || algorithmErr != nil || form.key.Algorithm == 0 || form.key.String() != value {
			return dnssecOperationForm{}, bind.ErrOperationInput
		}
	}
	return form, nil
}

func dnssecOperationProblem(err error) (int, string) {
	switch {
	case errors.Is(err, bind.ErrZoneNotFound):
		return http.StatusNotFound, "BindZoneNotFound"
	case errors.Is(err, bind.ErrDNSSECOperationChanged):
		return http.StatusConflict, "BindDNSSECOperationChanged"
	case errors.Is(err, bind.ErrZoneStatusChanged):
		return http.StatusConflict, "BindZoneStatusChanged"
	case errors.Is(err, bind.ErrFileTransactionPending):
		return http.StatusConflict, "BindDraftPendingRecovery"
	case errors.Is(err, bind.ErrDNSSECOperationManual):
		return http.StatusUnprocessableEntity, "BindDNSSECOperationManual"
	case errors.Is(err, bind.ErrDNSSECOperationsUnavailable):
		return http.StatusUnprocessableEntity, "BindDNSSECOperationUnavailable"
	case errors.Is(err, bind.ErrDNSSECZone), errors.Is(err, bind.ErrZoneStatusTarget):
		return http.StatusUnprocessableEntity, "BindDNSSECOperationsZone"
	case errors.Is(err, bind.ErrDNSSECNoPolicy):
		return http.StatusUnprocessableEntity, "BindDNSSECNoPolicy"
	case errors.Is(err, bind.ErrZoneUnloaded):
		return http.StatusUnprocessableEntity, "BindDNSSECOperationsUnloaded"
	default:
		return http.StatusServiceUnavailable, dnssecProblem(err, "BindDNSSECOperationFailed")
	}
}
