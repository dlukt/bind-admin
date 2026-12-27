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
	"github.com/dlukt/namedzone"
)

func (h *handler) registerZoneTransfers(mux *http.ServeMux) {
	for _, route := range []struct {
		command bind.ZoneTransferAction
		audit   journal.Action
	}{
		{bind.NotifyZone, journal.NotifyZone},
		{bind.RefreshZone, journal.RefreshZone},
		{bind.RetransferZone, journal.RetransferZone},
		{bind.ReloadZone, journal.ReloadRedirect},
	} {
		mux.HandleFunc("POST "+layouts.ZoneTransferPath+string(route.command), h.authorize(endpoint{
			rule:   access.Rule{Permission: access.Operate, Object: access.Object{Kind: access.Zones}},
			action: route.audit, maxBody: 8192,
		}, h.zoneTransfer(route.command, route.audit)))
	}
}

func (h *handler) zoneTransfer(command bind.ZoneTransferAction, action journal.Action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor := requestIdentity(r).user.ID
		target := access.Object{Kind: access.Zones}
		id, kind, err := transferForm(r)
		if err != nil {
			h.audit(r, actor, target, action, journal.InvalidInput)
			h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
			return
		}
		if !h.grants.Allows(requestIdentity(r).user, access.Rule{
			Permission: access.Operate, Object: access.Object{Kind: access.Zones, ID: id.GrantID()},
		}) {
			h.audit(r, actor, target, action, journal.Forbidden)
			h.requestError(w, r, http.StatusForbidden, "AccessDenied")
			return
		}
		if h.bind == nil {
			h.audit(r, actor, target, action, journal.Failed)
			h.requestError(w, r, http.StatusServiceUnavailable, "BindConfigurationUnavailable")
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 12*time.Second)
		defer cancel()
		resolved, err := h.bind.ControlZoneTransfer(ctx, id, kind, command)
		if resolved.Name != "" {
			target.ID = resolved.GrantID()
		}
		r = r.WithContext(context.WithoutCancel(r.Context()))
		if err != nil {
			h.audit(r, actor, target, action, journal.Failed)
			fallback := "BindTransferRequestFailed"
			if command == bind.ReloadZone {
				fallback = "BindClassicReloadFailed"
			}
			status, problem := http.StatusServiceUnavailable, transferProblem(err, fallback)
			switch {
			case errors.Is(err, bind.ErrZoneNotFound):
				status, problem = http.StatusNotFound, "BindZoneNotFound"
			case errors.Is(err, bind.ErrTransferIneligible), errors.Is(err, bind.ErrZoneStatusTarget):
				status = http.StatusUnprocessableEntity
			}
			h.requestError(w, r, status, problem)
			return
		}
		h.audit(r, actor, target, action, journal.Succeeded)
		path := zoneDetailPath(resolved, string(kind))
		h.setNotice(w, r, "zone-"+string(command), path)
		http.Redirect(w, r, path, http.StatusSeeOther)
	}
}

func transferForm(r *http.Request) (bind.ZoneID, namedzone.ZoneType, error) {
	if r.URL.RawQuery != "" || !datastar.FormContentType(r) || r.ParseForm() != nil {
		return bind.ZoneID{}, "", bind.ErrDraftChange
	}
	for name, values := range r.PostForm {
		switch name {
		case "name", "class", "view", "type", csrfField:
			if len(values) == 1 {
				continue
			}
		}
		return bind.ZoneID{}, "", bind.ErrDraftChange
	}
	name, class, view := r.PostForm.Get("name"), r.PostForm.Get("class"), r.PostForm.Get("view")
	kind := namedzone.ZoneType(r.PostForm.Get("type"))
	if !validBindQuery(name, 1024) || !validBindQuery(view, 1024) || !validBindQuery(class, 16) ||
		class == "" || view == "" || !zoneControlType(kind) {
		return bind.ZoneID{}, "", bind.ErrDraftChange
	}
	id, err := bind.NewZoneID(view, class, name)
	return id, kind, err
}

func zoneControlType(kind namedzone.ZoneType) bool {
	switch kind {
	case namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneStub, namedzone.ZoneMirror, namedzone.ZoneRedirect:
		return true
	default:
		return false
	}
}

func transferProblem(err error, fallback string) string {
	switch {
	case errors.Is(err, bind.ErrTransferVersion):
		return "BindTransferVersion"
	case errors.Is(err, bind.ErrTransferIneligible), errors.Is(err, bind.ErrZoneStatusTarget):
		return "BindTransferIneligible"
	case errors.Is(err, bind.ErrZoneStatusChanged):
		return "BindZoneStatusChanged"
	case errors.Is(err, bind.ErrFileTransactionPending):
		return "BindDraftPendingRecovery"
	default:
		return bindProblemMessage(err, fallback)
	}
}
