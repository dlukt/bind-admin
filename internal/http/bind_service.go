package http

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"sync"

	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) renderService(w http.ResponseWriter, r *http.Request, page layouts.ApplicationPage, status int, result pages.OperationResult) {
	data := pages.ServiceData{
		VersionProblem: "BindVersionUnavailable",
		StatusProblem:  "OperationsUnavailable",
		ShowLoadErrors: h.readBindObject(r, access.Zones, ""),
	}
	if h.bind != nil {
		var tasks sync.WaitGroup
		if page.Section.Path == layouts.OperationsPath {
			canOperate := h.grants.Allows(requestIdentity(r).user, access.Rule{Permission: access.Operate, Object: h.systemdTarget()})
			if canOperate {
				tasks.Go(func() { data.Operations = h.operationsData(r, result) })
			}
			if h.readBindObject(r, access.Operations, h.bind.ServiceUnit()) {
				tasks.Go(func() { data.Logs = h.operationLogs(r) })
				tasks.Go(func() { data.Statistics = h.operationStatistics(r) })
			}
			tasks.Go(func() {
				observed := h.bind.SystemdStatus(r.Context(), canOperate)
				data.Systemd = &observed
			})
		}
		tasks.Go(func() {
			version, err := h.bind.Version(r.Context())
			data.Version = version
			if err == nil {
				data.VersionProblem = ""
			}
		})
		tasks.Go(func() {
			runtime, err := h.bind.ServiceStatus(r.Context())
			data.Status = runtime
			data.StatusProblem = bindProblemMessage(err, "BindControlUnavailable")
		})
		if data.ShowLoadErrors {
			tasks.Go(func() {
				data.LoadErrors, data.LogProblem = h.serviceLoadErrors(r)
			})
		}
		tasks.Wait()
	} else {
		data.LogProblem = "BindLogNotConfigured"
		if page.Section.Path == layouts.OperationsPath {
			data.Systemd = &bind.SystemdStatus{Problem: bind.SystemdUnavailable}
			if h.grants.Allows(requestIdentity(r).user, access.Rule{Permission: access.Operate, Object: h.systemdTarget()}) {
				data.Operations = h.operationsData(r, result)
			}
		}
	}
	h.bindResponse(w, r, page, status, page.Section.Path, datastar.Element{
		ID: pages.ServiceStatusID, Component: pages.ServiceStatus(page.Locale, data, page.CSRF),
	}, func(page layouts.ApplicationPage) templ.Component { return pages.BindService(page, data) })
}

func (h *handler) serviceLoadErrors(r *http.Request) ([]pages.LoadErrorRow, string) {
	log, err := h.bind.ReadStatusLog(r.Context())
	if err != nil || len(log) == 0 {
		return nil, statusLogProblem(err)
	}
	inventory, problem := h.bindInventory(r)
	if inventory == nil {
		return nil, problem.Message
	}
	var rows []pages.LoadErrorRow
	for id, event := range log.ZoneEvents(inventory) {
		if event.LoadError.Reason == "" || !h.readBindObject(r, access.Zones, id.GrantID()) {
			continue
		}
		if zones := inventory.FindZones(id); len(zones) == 1 {
			rows = append(rows, pages.LoadErrorRow{Zone: h.zoneRow(r, zones[0]), Error: event.LoadError})
		}
	}
	slices.SortFunc(rows, func(a, b pages.LoadErrorRow) int { return cmp.Compare(b.Error.Position, a.Error.Position) })
	return rows[:min(5, len(rows))], ""
}

func statusLogProblem(err error) string {
	if errors.Is(err, bind.ErrNoStatusLog) {
		return "BindLogNotConfigured"
	}
	return bindProblemMessage(err, "BindLogUnavailable")
}
