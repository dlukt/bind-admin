package http

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/dlukt/namedzone"
)

func zoneSourcePath(id bind.ZoneID, file string, line int) string {
	path := zonePath(layouts.ZoneSourcePath, id, "primary")
	if file == "" {
		return path
	}
	query := url.Values{"source": {file}}
	if line > 0 {
		query.Set("line", strconv.Itoa(line))
	}
	return path + "&" + query.Encode() + "#zone-master-text"
}

func (h *handler) zoneSourceEditor(w http.ResponseWriter, r *http.Request) {
	inventory, zone, query := h.lookupZone(w, r, journal.ViewPage)
	if inventory == nil {
		return
	}
	if zone.InView != nil {
		h.sharedZoneEditor(w, r, inventory, zone)
		return
	}
	file := query.Get("source")
	if !validBindQuery(file, 4096) {
		h.requestError(w, r, http.StatusBadRequest, "BindFiltersInvalid")
		return
	}
	line, _ := strconv.Atoi(query.Get("line"))
	data := pages.ZoneSourceData{Zone: h.zoneRow(r, zone), URL: zoneSourcePath(zone.ID, "", 0), Line: line}
	var err error
	switch {
	case zone.Type == namedzone.ZoneSecondary:
		err = bind.ErrSecondaryReadOnly
	case !zone.IsStaticPrimary():
		err = bind.ErrNotStaticPrimary
	default:
		var master *bind.MasterFile
		master, err = h.bind.ReadMasterFile(r.Context(), inventory.WorkingDirectory, zone.ID, zone.MasterFile.Path)
		if err == nil {
			data.Paths = h.bind.EditableMasterSourcePaths(master)
			if file == "" && len(data.Paths) != 0 {
				file = data.Paths[0]
			}
			data.Source, err = h.bind.EditableMasterSource(master, file)
		}
	}
	status := http.StatusOK
	if err != nil {
		status = http.StatusUnprocessableEntity
		data.Problem = h.draftProblem(r, err, "BindMasterSourceUnavailable")
	}
	section := layouts.ZonesSection()
	section.Title = "BindMasterSourceEdit"
	page := h.applicationPage(r, section, status, "")
	page.Canonical = h.base.String() + data.URL
	_ = renderDocument(w, r, page.Locale, status, pages.ZoneSourceEditor(page, data))
}

func masterSourceChange(fields url.Values) (*bind.MasterSourceChange, error) {
	path, revision := fields.Get("source-path"), fields.Get("source-revision")
	if !filepath.IsAbs(path) || !validBindQuery(path, 4096) || len(revision) != 64 || len(fields["master-source"]) != 1 {
		return nil, bind.ErrDraftChange
	}
	if _, err := hex.DecodeString(revision); err != nil {
		return nil, bind.ErrDraftChange
	}
	return &bind.MasterSourceChange{Path: path, Revision: revision, Text: fields.Get("master-source")}, nil
}
