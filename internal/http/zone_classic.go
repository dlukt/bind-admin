package http

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/dlukt/namedzone"
)

func (h *handler) createClassicZone(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind := namedzone.ZoneType(query.Get("type"))
	if kind == "" {
		kind = namedzone.ZoneForward
	}
	if err != nil || len(query["type"]) > 1 || len(bind.ClassicZoneDirectives(kind)) == 0 {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return
	}
	inventory, problem := h.bindInventory(r)
	status := http.StatusOK
	data := pages.ClassicZoneData{Kind: kind, Problem: problem}
	if inventory == nil {
		status = http.StatusServiceUnavailable
	} else {
		for _, view := range inventory.Views {
			data.Views = append(data.Views, bind.DraftView{Name: view.Name, Class: view.Class})
		}
		for _, name := range bind.ClassicZoneDirectives(kind) {
			data.Fields = append(data.Fields, pages.ClassicZoneField{Name: name, Editable: true})
		}
	}
	section := layouts.ZonesSection()
	section.Title = "BindClassicZoneCreate"
	page := h.applicationPage(r, section, status, "")
	page.Canonical = h.base.String() + classicCreatePath(kind)
	_ = renderDocument(w, r, page.Locale, status, pages.ClassicZoneEditor(page, data))
}

func (h *handler) editClassicZone(w http.ResponseWriter, r *http.Request) {
	inventory, zone, _ := h.lookupZone(w, r, journal.ViewPage)
	if inventory == nil {
		return
	}
	names := bind.ClassicZoneDirectives(zone.Type)
	if len(names) == 0 {
		h.requestError(w, r, http.StatusNotFound, "BindZoneNotFound")
		return
	}
	data := pages.ClassicZoneData{Kind: zone.Type, Zone: h.zoneRow(r, zone)}
	if h.grants.Allows(requestIdentity(r).user, editConfiguration) && h.bind.CheckConfigSource(inventory, zone.Source.File) == nil {
		data.ConfigurationURL = configurationSourceURL(zone.Source.File)
	}
	for _, name := range names {
		values, editable := inventory.ClassicDirectiveInputs(zone, name)
		data.Fields = append(data.Fields, pages.ClassicZoneField{
			Name: name, Value: strings.Join(values, "\n"), Editable: editable,
		})
	}
	section := layouts.ZonesSection()
	section.Title = "BindClassicZoneEdit"
	page := h.applicationPage(r, section, http.StatusOK, "")
	page.Canonical = h.base.String() + zonePath(layouts.ClassicZoneEditPath, zone.ID, string(zone.Type))
	_ = renderDocument(w, r, page.Locale, http.StatusOK, pages.ClassicZoneEditor(page, data))
}

func classicCreatePath(kind namedzone.ZoneType) string {
	return bindPath(layouts.ClassicZoneCreatePath, "type", string(kind))
}

func classicDraftChanges(fields url.Values, mode bind.DraftDeclaration) ([]bind.DraftChange, string, error) {
	kind := namedzone.ZoneType(fields.Get("type"))
	names := bind.ClassicZoneDirectives(kind)
	if len(names) == 0 {
		return nil, layouts.ClassicZoneCreatePath, bind.ErrDraftChange
	}
	back := classicCreatePath(kind)
	view, class := fields.Get("view"), fields.Get("class")
	if mode == bind.DraftCreateClassic {
		var ok bool
		view, class, ok = splitZoneViewClass(fields.Get("view-class"))
		if !ok {
			return nil, back, bind.ErrDraftChange
		}
	}
	name := fields.Get("name")
	if !validBindQuery(name, 1024) || !validBindQuery(view, 1024) || !validBindQuery(class, 16) ||
		view == "" || class == "" {
		return nil, back, bind.ErrDraftChange
	}
	id, err := bind.NewZoneID(view, class, name)
	if err != nil {
		return nil, back, bind.ErrDraftChange
	}
	if mode == bind.DraftEditClassic {
		back = zonePath(layouts.ClassicZoneEditPath, id, string(kind))
	} else if mode == bind.DraftRemoveClassic {
		back = zoneDetailPath(id, string(kind))
	}
	change := bind.DraftChange{
		Zone: id, Declaration: mode,
		Classic: &bind.ClassicZoneChange{Type: kind, Settings: make(map[string][]string)},
	}
	for field, values := range fields {
		if len(values) != 1 {
			return nil, back, bind.ErrDraftChange
		}
		switch field {
		case "editor", "type", "name", "view", "class", "view-class", csrfField:
			continue
		case "config-path":
			path := strings.TrimSpace(values[0])
			if mode != bind.DraftCreateClassic || !validBindQuery(path, 4096) {
				return nil, back, bind.ErrDraftChange
			}
			change.ConfigPath = path
		default:
			if mode == bind.DraftRemoveClassic || !slices.Contains(names, field) {
				return nil, back, bind.ErrDraftChange
			}
			entries := []string{values[0]}
			if bind.ClassicZoneList(field) {
				entries = strings.Split(values[0], "\n")
			}
			change.Classic.Settings[field] = nil
			for _, entry := range entries {
				value := strings.TrimSpace(entry)
				if !validBindQuery(value, 4096) {
					return nil, back, bind.ErrClassicZoneOption
				}
				if value != "" {
					change.Classic.Settings[field] = append(change.Classic.Settings[field], value)
				}
			}
		}
	}
	return []bind.DraftChange{change}, back, nil
}

func (h *handler) readSharedZone(r *http.Request, inventory *bind.Inventory, zone bind.Zone) (bind.Zone, bool) {
	source, ok := inventory.InViewSource(zone)
	if !ok || !h.readBindObject(r, access.Zones, zone.ID.GrantID()) ||
		!h.readBindObject(r, access.Zones, source.ID.GrantID()) {
		return bind.Zone{}, false
	}
	return source, true
}

func (h *handler) sharedZoneEditor(w http.ResponseWriter, r *http.Request, inventory *bind.Inventory, zone bind.Zone) {
	source, ok := h.readSharedZone(r, inventory, zone)
	if !ok {
		h.requestError(w, r, http.StatusForbidden, "BindSharedStatusDenied")
		return
	}
	data := h.zoneRow(r, source)
	if source.HasStaticPrimarySource() || source.IsDynamicPrimary() && r.URL.Path == layouts.ZoneRecordsPath {
		data.URL = zonePath(r.URL.Path, source.ID, string(source.Type))
	}
	section := layouts.ZonesSection()
	section.Title = "BindSharedZoneTitle"
	page := h.applicationPage(r, section, http.StatusOK, "")
	page.Canonical = h.base.String() + zonePath(r.URL.Path, zone.ID, string(zone.Type))
	_ = renderDocument(w, r, page.Locale, http.StatusOK, pages.SharedZoneEditor(page, h.zoneRow(r, zone), data))
}
