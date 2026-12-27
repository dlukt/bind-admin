package http

import (
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) registerCatalogZones(mux *http.ServeMux) {
	mux.HandleFunc("GET "+layouts.CatalogZonesPath, h.authorize(endpoint{
		rule: sectionAccess["/zones"], action: journal.ViewPage,
	}, h.catalogZones))
}

func (h *handler) catalogZones(w http.ResponseWriter, r *http.Request) {
	query, parseErr := url.ParseQuery(r.URL.RawQuery)
	id, term, number, valid := catalogQuery(query)
	if parseErr != nil || !valid {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return
	}
	if id.Name != "" && !h.readBindObject(r, access.Zones, id.GrantID()) {
		h.audit(r, requestIdentity(r).user.ID, access.Object{Kind: access.Zones}, journal.ViewPage, journal.Forbidden)
		h.requestError(w, r, http.StatusForbidden, "AccessDenied")
		return
	}
	inventory, problem := h.bindInventory(r)
	data := pages.CatalogZonesData{Problem: problem}
	status, path := http.StatusOK, layouts.CatalogZonesPath
	if inventory == nil {
		status = http.StatusServiceUnavailable
	} else if id.Name == "" {
		for _, ref := range inventory.CatalogZones() {
			if h.readBindObject(r, access.Zones, ref.ID.GrantID()) {
				data.Catalogs = append(data.Catalogs, h.catalogReference(r, ref))
			}
		}
	} else {
		refs := inventory.CatalogZones()
		index := slices.IndexFunc(refs, func(ref bind.ZoneReference) bool { return ref.ID == id })
		if index < 0 {
			h.requestError(w, r, http.StatusNotFound, "BindCatalogNotFound")
			return
		}
		path = zoneRecordsResultPath(catalogZoneURL(id), term, number)
		data.Selected = h.catalogDetails(r, inventory, refs[index], term, number)
	}
	section := layouts.ZonesSection()
	section.Title = "BindCatalogZones"
	page := h.applicationPage(r, section, status, "")
	page.Canonical = h.base.String() + path
	if data.Selected != nil {
		data.Selected.Zone.CSRF = page.CSRF
	}
	_ = renderDocument(w, r, page.Locale, status, pages.CatalogZones(page, data))
}

func catalogQuery(query url.Values) (bind.ZoneID, string, int, bool) {
	if len(query) == 0 {
		return bind.ZoneID{}, "", 1, true
	}
	for name, values := range query {
		if len(values) != 1 || !slices.Contains([]string{"name", "class", "view", "q", "page"}, name) {
			return bind.ZoneID{}, "", 0, false
		}
	}
	name, class, view := query.Get("name"), query.Get("class"), query.Get("view")
	term, queryOK := bindSearchQuery(query)
	number, pageOK := zoneRecordPage(query.Get("page"))
	if !queryOK || !pageOK || view == "" || class == "" || !validBindQuery(name, 1024) ||
		!validBindQuery(view, 1024) || !validBindQuery(class, 16) {
		return bind.ZoneID{}, "", 0, false
	}
	id, err := bind.NewZoneID(view, class, name)
	return id, term, number, err == nil
}

func catalogZoneURL(id bind.ZoneID) string {
	return bindPath(layouts.CatalogZonesPath, "name", id.Name, "class", id.Class, "view", id.View)
}

func (h *handler) catalogReference(r *http.Request, ref bind.ZoneReference) pages.CatalogReference {
	row := pages.CatalogReference{ID: ref.ID, URL: catalogZoneURL(ref.ID)}
	if h.canReadReferenceSource(r, ref.Source) {
		row.Source = ref.Source
	}
	return row
}

func (h *handler) canReadReferenceSource(r *http.Request, source bind.Source) bool {
	read := func(path string) bool { return h.readBindObject(r, access.Configuration, path) }
	return source.File != "" && read(source.File) && source.ArgumentsAllowed(read)
}

func (h *handler) catalogDetails(r *http.Request, inventory *bind.Inventory, ref bind.ZoneReference, term string, number int) *pages.CatalogDetailsData {
	data := &pages.CatalogDetailsData{Reference: h.catalogReference(r, ref), Query: term}
	path := data.Reference.Source.File
	if h.grants.Allows(requestIdentity(r).user, editConfiguration) &&
		validConfigurationSourcePath(path) && h.bind.CheckConfigSource(inventory, path) == nil {
		data.ConfigurationURL = configurationSourceURL(path)
	}
	zone, found := inventory.CatalogDeclaration(ref.ID)
	if !found {
		data.Problem.Message = "BindCatalogNoDeclaration"
		return data
	}
	data.Zone.Zone = h.zoneRow(r, zone)
	if h.canOperateZone(r, zone.ID) && zone.InView == nil {
		_, statusErr := h.bind.ZoneStatus(r.Context(), zone)
		actions, err := h.bind.ZoneTransferActions(r.Context(), zone, statusErr)
		data.Zone.TransferActions = actions
		data.Zone.TransferProblem = transferProblem(err, "BindZoneStatusUnavailable")
	}
	source := zone
	if zone.InView != nil {
		source, found = h.readSharedZone(r, inventory, zone)
		if !found {
			data.Problem.Message = "BindSharedStatusDenied"
			return data
		}
	}
	snapshot, err := h.bind.ReadCatalog(r.Context(), inventory.WorkingDirectory, source)
	if err != nil {
		data.Problem.Message = catalogProblem(err)
		return data
	}
	data.Version, data.Serial = snapshot.Version, snapshot.Serial
	data.Live = snapshot.File == ""
	if h.readBindObject(r, access.Configuration, snapshot.File) {
		data.File = snapshot.File
	}
	h.catalogMemberPage(r, inventory, data, snapshot.Members, number)
	return data
}

func (h *handler) catalogMemberPage(r *http.Request, inventory *bind.Inventory, data *pages.CatalogDetailsData, members []bind.CatalogMember, number int) {
	offset, term := (number-1)*zoneRecordPageSize, strings.ToLower(data.Query)
	total := 0
	for _, member := range members {
		id := bind.ZoneID{View: data.Reference.ID.View, Class: data.Reference.ID.Class, Name: member.Name}
		if !bindMatch(term, member.Name, member.Owner) || !h.readBindObject(r, access.Zones, id.GrantID()) {
			continue
		}
		if total >= offset && len(data.Members) < zoneRecordPageSize {
			row := pages.CatalogMemberRow{Name: member.Name, Owner: member.Owner}
			if h.canReadReferenceSource(r, member.Source) {
				row.Source = member.Source
			}
			if zone, found := inventory.CatalogDeclaration(id); found {
				row.URL = zoneDetailPath(zone.ID, string(zone.Type))
			}
			data.Members = append(data.Members, row)
		}
		total++
	}
	if number > 1 {
		data.PrevURL = zoneRecordsResultPath(data.Reference.URL, data.Query, number-1)
	}
	if offset+zoneRecordPageSize < total {
		data.NextURL = zoneRecordsResultPath(data.Reference.URL, data.Query, number+1)
	}
}

func catalogProblem(err error) string {
	switch {
	case errors.Is(err, bind.ErrCatalogData):
		return "BindCatalogDataInvalid"
	case errors.Is(err, bind.ErrCatalogTransfer):
		return "BindCatalogTransferUnavailable"
	case errors.Is(err, fs.ErrNotExist):
		return "BindCatalogFileMissing"
	default:
		return bindProblemMessage(err, "BindCatalogUnavailable")
	}
}
