package http

import (
	"context"
	"net/http"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

func (h *handler) systemdTarget() access.Object {
	target := access.Object{Kind: access.Operations}
	if h.bind != nil {
		target.ID = h.bind.ServiceUnit()
	}
	return target
}

func (h *handler) registerSystemd(mux *http.ServeMux) {
	target := h.systemdTarget()
	for _, route := range []struct {
		command bind.ServiceAction
		audit   journal.Action
	}{
		{bind.StartService, journal.StartService},
		{bind.StopService, journal.StopService},
		{bind.RestartService, journal.RestartService},
	} {
		mux.HandleFunc("POST "+layouts.ServiceControlPath+string(route.command), h.authorize(endpoint{
			rule: access.Rule{Permission: access.Operate, Object: target}, action: route.audit, maxBody: 1024,
		}, h.systemdAction(target, route.command, route.audit)))
	}
}

func (h *handler) systemdAction(target access.Object, command bind.ServiceAction, action journal.Action) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor := requestIdentity(r).user.ID
		if !validSystemdForm(r) {
			h.audit(r, actor, target, action, journal.InvalidInput)
			h.requestError(w, r, http.StatusUnprocessableEntity, "RequestRejected")
			return
		}
		problem := bind.SystemdUnavailable
		if h.bind != nil {
			// Finish the bounded operation and record its result even if the
			// client disconnects after authorizing it.
			problem = h.bind.ControlSystemd(context.WithoutCancel(r.Context()), command)
		}
		if problem != "" {
			h.audit(r, actor, target, action, journal.Failed)
			h.renderSection(w, r, layouts.OperationsSection(), http.StatusServiceUnavailable, "SystemdProblem."+string(problem))
			return
		}
		h.audit(r, actor, target, action, journal.Succeeded)
		h.setNotice(w, r, "systemd-"+string(command), layouts.OperationsPath)
		http.Redirect(w, r, layouts.OperationsPath, http.StatusSeeOther)
	}
}

func validSystemdForm(r *http.Request) bool {
	if r.URL.RawQuery != "" || !datastar.FormContentType(r) || r.ParseForm() != nil {
		return false
	}
	return len(r.PostForm) == 0 || (len(r.PostForm) == 1 && len(r.PostForm[csrfField]) == 1)
}
