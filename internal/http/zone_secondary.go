package http

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/dlukt/namedzone"
)

func (h *handler) createSecondary(w http.ResponseWriter, r *http.Request) {
	inventory, problem := h.bindInventory(r)
	status := http.StatusOK
	data := pages.SecondaryDeclarationData{Problem: problem}
	if inventory == nil {
		status = http.StatusServiceUnavailable
	} else {
		for _, view := range inventory.Views {
			data.Views = append(data.Views, bind.DraftView{Name: view.Name, Class: view.Class})
		}
	}
	section := layouts.ZonesSection()
	section.Title = "BindSecondaryCreate"
	page := h.applicationPage(r, section, status, "")
	page.Canonical = h.canonical(layouts.SecondaryCreatePath)
	_ = renderDocument(w, r, page.Locale, status, pages.SecondaryDeclaration(page, data))
}

func (h *handler) editSecondary(w http.ResponseWriter, r *http.Request) {
	inventory, zone, _ := h.lookupZone(w, r, journal.ViewPage)
	if inventory == nil {
		return
	}
	if zone.Type != namedzone.ZoneSecondary {
		h.requestError(w, r, http.StatusNotFound, "BindZoneNotFound")
		return
	}
	values, editable := zone.SecondaryPrimaryInputs()
	data := pages.SecondaryDeclarationData{
		Zone: h.zoneRow(r, zone), Primaries: strings.Join(values, "\n"), KeepPrimaries: !editable,
		File: zone.File,
	}
	section := layouts.ZonesSection()
	section.Title = "BindSecondaryEdit"
	page := h.applicationPage(r, section, http.StatusOK, "")
	page.Canonical = h.base.String() + zonePath(layouts.SecondaryEditPath, zone.ID, string(zone.Type))
	_ = renderDocument(w, r, page.Locale, http.StatusOK, pages.SecondaryDeclaration(page, data))
}

func secondaryDraftChanges(fields url.Values) ([]bind.DraftChange, string, error) {
	mode := bind.DraftDeclaration(fields.Get("editor"))
	back := layouts.SecondaryCreatePath
	name, view, class := fields.Get("name"), fields.Get("view"), fields.Get("class")
	if mode == bind.DraftCreateSecondary {
		var ok bool
		view, class, ok = splitZoneViewClass(fields.Get("view-class"))
		if !ok {
			return nil, back, bind.ErrDraftChange
		}
	}
	if !validBindQuery(name, 1024) || !validBindQuery(view, 1024) || !validBindQuery(class, 16) {
		return nil, back, bind.ErrDraftChange
	}
	id, err := bind.NewZoneID(view, class, name)
	if err != nil {
		return nil, back, bind.ErrDraftChange
	}
	configPath := strings.TrimSpace(fields.Get("config-path"))
	if mode == bind.DraftEditSecondary {
		back = zonePath(layouts.SecondaryEditPath, id, "secondary")
	}
	if !validBindQuery(configPath, 4096) || len(fields["master-file"]) != 1 || len(fields["primaries"]) > 1 {
		return nil, back, bind.ErrDraftChange
	}
	change := bind.DraftChange{Zone: id, Declaration: mode, ConfigPath: configPath, Secondary: new(bind.SecondaryOptions)}
	file := strings.TrimSpace(fields.Get("master-file"))
	if !validBindQuery(file, 4096) {
		return nil, back, bind.ErrSecondaryFile
	}
	change.Secondary.File = &file
	if fields.Has("primaries") {
		for line := range strings.SplitSeq(fields.Get("primaries"), "\n") {
			if v := strings.TrimSpace(line); v != "" {
				change.Secondary.Primaries = append(change.Secondary.Primaries, v)
			}
		}
		if len(change.Secondary.Primaries) == 0 {
			return nil, back, bind.ErrSecondaryPrimaries
		}
	}
	return []bind.DraftChange{change}, back, nil
}

func splitZoneViewClass(value string) (view, class string, ok bool) {
	split := strings.LastIndexByte(value, '/')
	if split <= 0 || split == len(value)-1 {
		return "", "", false
	}
	return value[:split], value[split+1:], true
}
