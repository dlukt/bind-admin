package http

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/datastar"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/dlukt/namedzone"
)

func (h *handler) renderZones(w http.ResponseWriter, r *http.Request, page layouts.ApplicationPage, status int) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	term, valid := bindSearchQuery(query)
	view, kind := query.Get("view"), query.Get("type")
	if err != nil || !valid || !validBindQuery(view, 1024) || !validBindQuery(kind, 64) {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return
	}
	data := pages.ZonesData{Filter: pages.ZoneFilter{Query: term, View: view, Type: kind}}
	inventory, problem := h.bindInventory(r)
	data.Problem = problem
	if inventory != nil {
		data.CanEdit = h.canEditZones(r)
		h.zoneResults(r, inventory, &data)
	}
	path := bindPath(page.Section.Path, "q", term, "view", view, "type", kind)
	h.bindResponse(w, r, page, status, path, datastar.Element{
		ID: pages.ZoneResultsID, Component: pages.ZoneResults(page.Locale, data),
	}, func(page layouts.ApplicationPage) templ.Component { return pages.Zones(page, data) })
}

func (h *handler) zoneResults(r *http.Request, inventory *bind.Inventory, data *pages.ZonesData) {
	views, types := make(map[string]bool), make(map[string]bool)
	term := strings.ToLower(data.Filter.Query)
	for _, zone := range inventory.Zones {
		if !h.readBindObject(r, access.Zones, zone.ID.GrantID()) {
			continue
		}
		kind := string(zone.Type)
		if !views[zone.ID.View] {
			views[zone.ID.View] = true
			data.Views = append(data.Views, zone.ID.View)
		}
		if !types[kind] {
			types[kind] = true
			data.Types = append(data.Types, kind)
		}
		if (data.Filter.View == "" || data.Filter.View == zone.ID.View) &&
			(data.Filter.Type == "" || data.Filter.Type == kind) &&
			bindMatch(term, zone.ID.Name, zone.ID.Class, zone.ID.View, kind) {
			data.Zones = append(data.Zones, h.zoneRow(r, zone))
		}
	}
	slices.Sort(data.Types)
}

func (h *handler) zoneRow(r *http.Request, zone bind.Zone) pages.ZoneRow {
	row := pages.ZoneRow{ID: zone.ID, Type: string(zone.Type)}
	if h.readBindObject(r, access.Configuration, zone.Source.File) {
		row.Source = zone.Source
	}
	row.URL = zoneDetailPath(row.ID, row.Type)
	return row
}

func zoneDetailPath(id bind.ZoneID, kind string) string {
	return zonePath(layouts.ZoneDetailPath, id, kind)
}

func zonePath(path string, id bind.ZoneID, kind string) string {
	return bindPath(path, "name", id.Name, "class", id.Class, "view", id.View, "type", kind)
}

func (h *handler) zoneDetail(w http.ResponseWriter, r *http.Request) {
	inventory, zone, query := h.lookupZone(w, r, journal.ViewPage)
	if inventory == nil {
		return
	}
	term, valid := bindSearchQuery(query)
	number, pageOK := zoneRecordPage(query.Get("page"))
	if !valid || !pageOK {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return
	}
	section := layouts.ZonesSection()
	data := h.zoneDetailsData(r, inventory, zone)
	if zone.HasStaticPrimarySource() || zone.IsDynamicPrimary() || zone.Type == namedzone.ZoneSecondary {
		records := h.zoneRecordsData(r, inventory, zone, term, number)
		data.Records = &records
	}
	path := zoneRecordsResultPath(data.Zone.URL, term, number)
	page := h.applicationPage(r, section, http.StatusOK, h.takeNotice(w, r, path))
	data.CSRF = page.CSRF
	h.bindResponse(w, r, page, http.StatusOK, path, datastar.Element{
		ID: pages.ZoneStatusID, Component: pages.ZoneDetailsResult(page.Locale, data),
	}, func(page layouts.ApplicationPage) templ.Component { return pages.ZoneDetails(page, data) })
}

func (h *handler) lookupZone(w http.ResponseWriter, r *http.Request, action journal.Action) (*bind.Inventory, bind.Zone, url.Values) {
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	requested := query.Get("name")
	view, class, kind := query.Get("view"), query.Get("class"), query.Get("type")
	if queryErr != nil || !validBindQuery(requested, 1024) || !validBindQuery(view, 1024) ||
		!validBindQuery(class, 16) || !validBindQuery(kind, 64) {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return nil, bind.Zone{}, nil
	}
	id, err := bind.NewZoneID(view, class, requested)
	if err != nil {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return nil, bind.Zone{}, nil
	}
	if !h.readBindObject(r, access.Zones, id.GrantID()) {
		h.audit(r, requestIdentity(r).user.ID, access.Object{Kind: access.Zones}, action, journal.Forbidden)
		h.requestError(w, r, http.StatusForbidden, "AccessDenied")
		return nil, bind.Zone{}, nil
	}
	inventory, problem := h.bindInventory(r)
	if inventory == nil {
		h.requestError(w, r, http.StatusServiceUnavailable, problem.Message)
		return nil, bind.Zone{}, nil
	}
	matches := inventory.FindZones(id)
	if kind != "" {
		matches = slices.DeleteFunc(matches, func(zone bind.Zone) bool { return string(zone.Type) != kind })
	}
	if len(matches) != 1 {
		h.requestError(w, r, http.StatusNotFound, "BindZoneNotFound")
		return nil, bind.Zone{}, nil
	}
	return inventory, matches[0], query
}

func (h *handler) zoneDetailsData(r *http.Request, inventory *bind.Inventory, zone bind.Zone) pages.ZoneDetailsData {
	data := pages.ZoneDetailsData{Zone: h.zoneRow(r, zone), InlineSource: zone.InlineSigning}
	if h.canEditZones(r) {
		data.CanRemovePrimary = zone.IsStaticPrimary()
		if zone.Type == namedzone.ZoneSecondary {
			data.SecondaryEditURL = zonePath(layouts.SecondaryEditPath, zone.ID, string(zone.Type))
		} else if len(bind.ClassicZoneDirectives(zone.Type)) != 0 {
			data.ClassicEditURL = zonePath(layouts.ClassicZoneEditPath, zone.ID, string(zone.Type))
		}
	}
	for _, ref := range inventory.CatalogZones() {
		if ref.ID == zone.ID {
			if catalog, found := inventory.CatalogDeclaration(ref.ID); found && catalog.Type == zone.Type {
				data.CatalogURL = catalogZoneURL(zone.ID)
			}
			break
		}
	}
	for _, ref := range inventory.ResponsePolicyZones() {
		if ref.ID == zone.ID && (zone.Type == namedzone.ZonePrimary || zone.Type == namedzone.ZoneSecondary || zone.Type == bind.ZoneInView) {
			data.PolicyZone = true
			if h.canReadReferenceSource(r, ref.Source) {
				data.PolicySource = ref.Source
			}
			data.PolicySettings = h.grants.Allows(requestIdentity(r).user, editConfiguration)
			break
		}
	}
	live := zone
	if zone.InView != nil {
		source, ok := h.readSharedZone(r, inventory, zone)
		if !ok {
			data.StatusProblem = "BindSharedStatusDenied"
			return data
		}
		live = source
		data.InView = h.zoneRow(r, source)
	}
	if zone.MasterFile != nil {
		file, resolved, err := h.bind.OpenRead(inventory.WorkingDirectory, zone.MasterFile.Path)
		if err == nil {
			data.MasterFile = resolved
			file.Close()
		} else {
			data.MasterProblem = bindProblemMessage(err, "BindMasterUnavailable")
		}
	}
	readConfig := func(path string) bool { return h.readBindObject(r, access.Configuration, path) }
	for _, option := range bind.ReadableOptions(zone.EffectiveOptions) {
		if !option.Source.ArgumentsAllowed(readConfig) {
			option.Value = ""
		}
		if !readConfig(option.Source.File) {
			option.Source = bind.Source{}
		}
		data.Options = append(data.Options, option)
	}

	runtime, err := h.bind.ZoneStatus(r.Context(), live)
	data.Status = runtime
	switch {
	case errors.Is(err, bind.ErrZoneStatusTarget):
		data.StatusProblem = "BindZoneStatusUnsupported"
	case errors.Is(err, bind.ErrZoneStatusChanged):
		data.StatusProblem = "BindZoneStatusChanged"
	case live.Type == namedzone.ZoneSecondary && errors.Is(err, bind.ErrZoneUnloaded):
		data.StatusProblem = "BindSecondaryUnloaded"
	case errors.Is(err, bind.ErrZoneUnloaded):
		data.StatusProblem = "BindClassicZoneUnloaded"
	default:
		data.StatusProblem = bindProblemMessage(err, "BindZoneStatusUnavailable")
	}
	if err == nil {
		data.DNSSEC = h.zoneDNSSECData(r, zone, live, runtime)
	}
	if h.canOperateZone(r, zone.ID) {
		actions, err := h.bind.ZoneTransferActions(r.Context(), zone, err)
		data.TransferActions = actions
		data.TransferProblem = transferProblem(err, "BindZoneStatusUnavailable")
	}

	if len(inventory.FindZones(live.ID)) > 1 {
		// RNDC distinguishes a root zone from a redirect, but the log's zone
		// prefix does not always distinguish both declarations.
		data.LogProblem = "BindLogAmbiguous"
		return data
	}
	log, err := h.bind.ReadStatusLog(r.Context())
	data.Events = log.ZoneEvents(inventory)[live.ID]
	data.LogProblem = statusLogProblem(err)
	return data
}

func (h *handler) canOperateZone(r *http.Request, id bind.ZoneID) bool {
	return h.grants.Allows(requestIdentity(r).user, access.Rule{
		Permission: access.Operate, Object: access.Object{Kind: access.Zones, ID: id.GrantID()},
	})
}
