package http

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

type operationRequest struct {
	path     string
	action   journal.Action
	target   access.Object
	fields   []string
	title    string
	fallback string
	perform  func(context.Context, url.Values) (pages.OperationResult, error)
}

func (h *handler) registerOperations(mux *http.ServeMux) {
	unit := h.systemdTarget()
	register := func(operation operationRequest) {
		mux.HandleFunc("POST "+operation.path, h.authorize(endpoint{
			rule: access.Rule{Permission: access.Operate, Object: operation.target}, action: operation.action, maxBody: 8192,
		}, h.runOperation(operation)))
	}
	register(operationRequest{
		path: layouts.ConfigurationCheckPath, action: journal.CheckConfiguration, target: configurationObject,
		title: "BindOperationCheck", fallback: "BindOperationCheckUnavailable",
		perform: func(ctx context.Context, _ url.Values) (pages.OperationResult, error) {
			validation, err := h.bind.CheckConfiguration(ctx)
			return pages.OperationResult{Validation: validation, Message: "BindOperationChecked"}, err
		},
	})
	register(operationRequest{
		path: layouts.ReconfigurePath, action: journal.Reconfigure, target: unit,
		title: "BindOperationReconfigure", fallback: "BindOperationReconfigureFailed",
		perform: func(ctx context.Context, _ url.Values) (pages.OperationResult, error) {
			validation, err := h.bind.Reconfigure(ctx)
			return pages.OperationResult{Validation: validation, Message: "BindOperationReconfigured", Detail: unit.ID}, err
		},
	})
	register(operationRequest{
		path: layouts.ReloadZonePath, action: journal.ReloadPrimary, target: access.Object{Kind: access.Zones}, fields: []string{"zone"},
		title: "BindOperationReload", fallback: "BindOperationReloadFailed",
		perform: h.reloadPrimary,
	})
	register(operationRequest{
		path: layouts.DNSDiagnosticPath, action: journal.QueryDNS, target: unit, fields: []string{"view-class", "name", "type"},
		title: "BindOperationDNS", fallback: "BindOperationDNSFailed",
		perform: h.queryDNS,
	})
	for _, cache := range []struct {
		command bind.CacheAction
		audit   journal.Action
	}{
		{bind.FlushCache, journal.FlushCache},
		{bind.FlushCacheName, journal.FlushCacheName},
		{bind.FlushCacheTree, journal.FlushCacheTree},
	} {
		fields := []string{"view"}
		if cache.command != bind.FlushCache {
			fields = append(fields, "name")
		}
		register(operationRequest{
			path: layouts.CacheControlPath + string(cache.command), action: cache.audit, target: unit, fields: fields,
			title: "BindOperationCache." + string(cache.command), fallback: "BindOperationCacheFailed",
			perform: func(ctx context.Context, values url.Values) (pages.OperationResult, error) {
				view := values.Get("view")
				name, err := h.bind.Flush(ctx, cache.command, view, values.Get("name"))
				result := pages.OperationResult{Message: "BindOperationCacheFlushed"}
				if err == nil {
					result.Detail = view
					if name != "" {
						result.Detail += " · " + name
					}
				}
				return result, err
			},
		})
	}
}

func (h *handler) runOperation(operation operationRequest) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		result := pages.OperationResult{Title: operation.title}
		err := bind.ErrOperationInput
		if validOperationForm(r, operation.fields) {
			if h.bind == nil {
				err = errOperationsUnavailable
			} else {
				// Once accepted, control commands run to a bounded result even
				// when the browser disconnects before receiving the response.
				r = r.WithContext(context.WithoutCancel(r.Context()))
				_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(bind.OperationTimeout + 10*time.Second))
				ctx, cancel := context.WithTimeout(r.Context(), bind.OperationTimeout)
				defer cancel()
				result, err = operation.perform(ctx, r.PostForm)
				result.Title = operation.title
			}
		}
		target := operation.target
		if result.Zone.Name != "" {
			target.ID = result.Zone.GrantID()
		}
		status, outcome := http.StatusOK, journal.Succeeded
		if err != nil {
			result.Message = ""
			status, outcome, result.Problem = h.operationProblem(r, err, operation.fallback)
		}
		h.audit(r, requestIdentity(r).user.ID, target, operation.action, outcome)
		h.operationResponse(w, r, status, result)
	}
}

func validOperationForm(r *http.Request, fields []string) bool {
	if r.URL.RawQuery != "" || !datastar.FormContentType(r) || r.ParseForm() != nil {
		return false
	}
	for key, values := range r.PostForm {
		if len(values) != 1 || (key != csrfField && !slices.Contains(fields, key)) {
			return false
		}
	}
	for _, field := range fields {
		if r.PostForm.Get(field) == "" {
			return false
		}
	}
	return true
}

func (h *handler) reloadPrimary(ctx context.Context, values url.Values) (pages.OperationResult, error) {
	key := values.Get("zone")
	parts := strings.SplitN(key, "/", 3)
	if len(parts) != 3 || len(key) > 4096 {
		return pages.OperationResult{}, bind.ErrOperationInput
	}
	view, viewErr := url.PathUnescape(parts[0])
	name, nameErr := url.PathUnescape(parts[2])
	if viewErr != nil || nameErr != nil || !validBindQuery(view, 1024) || !validBindQuery(name, 1024) || !validBindQuery(parts[1], 16) {
		return pages.OperationResult{}, bind.ErrOperationInput
	}
	id, err := bind.NewZoneID(view, parts[1], name)
	if err != nil || id.GrantID() != key {
		return pages.OperationResult{}, bind.ErrOperationInput
	}
	result, err := h.bind.ReloadPrimary(ctx, id)
	return pages.OperationResult{
		Zone: result.Zone, Validation: result.Validation, Serial: result.Serial, Message: "BindOperationReloaded",
	}, err
}

func (h *handler) queryDNS(ctx context.Context, values url.Values) (pages.OperationResult, error) {
	viewClass := values.Get("view-class")
	separator := strings.LastIndexByte(viewClass, '/')
	if separator <= 0 || !validBindQuery(viewClass, 1040) {
		return pages.OperationResult{}, bind.ErrOperationInput
	}
	query, err := h.bind.QueryDNS(ctx, viewClass[:separator], viewClass[separator+1:], values.Get("name"), values.Get("type"))
	return pages.OperationResult{DNS: query}, err
}

var errOperationsUnavailable = errors.New("BIND operations are unavailable")

func (h *handler) operationProblem(r *http.Request, err error, fallback string) (int, journal.Result, pages.BindProblem) {
	status, outcome := http.StatusServiceUnavailable, journal.Failed
	problem := h.draftProblem(r, err, fallback)
	switch {
	case errors.Is(err, errOperationsUnavailable):
		problem.Message = "OperationsUnavailable"
	case errors.Is(err, bind.ErrOperationInput):
		status, outcome, problem.Message = http.StatusUnprocessableEntity, journal.InvalidInput, "BindOperationInput"
	case errors.Is(err, bind.ErrZoneNotFound):
		status = http.StatusNotFound
	case errors.Is(err, bind.ErrNotStaticPrimary):
		status, problem.Message = http.StatusUnprocessableEntity, "BindOperationReloadStatic"
	case errors.Is(err, bind.ErrDraftDNSTarget):
		status, problem.Message = http.StatusUnprocessableEntity, "BindOperationDNSTarget"
	case errors.Is(err, bind.ErrCacheView):
		status, problem.Message = http.StatusUnprocessableEntity, "BindOperationCacheView"
	case errors.Is(err, bind.ErrDraftValidation):
		status, problem.Message = http.StatusUnprocessableEntity, "BindOperationCheckFailed"
	case errors.Is(err, bind.ErrCacheUnavailable):
		problem.Message = "BindOperationCacheUnavailable"
	case errors.Is(err, bind.ErrDraftLiveState) && fallback == "BindOperationReloadFailed":
		problem.Message = "BindOperationSerialMismatch"
	}
	return status, outcome, problem
}

func (h *handler) operationResponse(w http.ResponseWriter, r *http.Request, status int, result pages.OperationResult) {
	page := h.applicationPage(r, layouts.OperationsSection(), status, "")
	if datastar.IsRequest(r) {
		w.Header().Set("Content-Language", page.Locale.Language)
		if err := datastar.WritePatch(w, r, http.StatusOK, pages.OperationResultID, pages.OperationResultPanel(page.Locale, result)); err != nil {
			h.audit(r, requestIdentity(r).user.ID, h.systemdTarget(), journal.ViewPage, journal.Failed)
		}
		return
	}
	h.renderService(w, r, page, status, result)
}

func (h *handler) operationsData(r *http.Request, result pages.OperationResult) *pages.OperationsData {
	data := &pages.OperationsData{Result: result}
	if h.bind == nil {
		data.TargetProblem.Message = "OperationsUnavailable"
		return data
	}
	data.Unit = h.bind.ServiceUnit()
	targets, err := h.bind.OperationTargets(r.Context())
	data.Targets = targets
	if err != nil {
		data.TargetProblem = h.draftProblem(r, err, "BindConfigurationUnavailable")
	}
	data.CacheActions, _ = h.bind.CacheActions(r.Context())
	return data
}
