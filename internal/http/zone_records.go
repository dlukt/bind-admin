package http

import (
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/dlukt/namedzone"
)

const zoneRecordPageSize = 50

func zoneRecordPage(value string) (int, bool) {
	if value == "" {
		return 1, true
	}
	page, err := strconv.ParseUint(value, 10, 16)
	return int(page), err == nil && page > 0
}

func zoneRecordsResultPath(detail, query string, page int) string {
	extra := make(url.Values)
	if query != "" {
		extra.Set("q", query)
	}
	if page > 1 {
		extra.Set("page", strconv.Itoa(page))
	}
	if len(extra) == 0 {
		return detail
	}
	return detail + "&" + extra.Encode()
}

func (h *handler) zoneMaster(r *http.Request, inventory *bind.Inventory, zone bind.Zone) (*bind.MasterFile, error) {
	if zone.Type == namedzone.ZoneSecondary {
		return nil, bind.ErrSecondaryReadOnly
	}
	if zone.IsDynamicPrimary() {
		return h.bind.ReadDynamicPrimary(r.Context(), zone.ID)
	}
	if !zone.IsStaticPrimary() {
		return nil, bind.ErrNotStaticPrimary
	}
	master, err := h.bind.ReadMasterFile(r.Context(), inventory.WorkingDirectory, zone.ID, zone.MasterFile.Path)
	if err != nil {
		return nil, err
	}
	return master, master.Validate()
}

func (h *handler) readableZoneMaster(r *http.Request, inventory *bind.Inventory, zone bind.Zone) (*bind.MasterFile, error) {
	if zone.Type != namedzone.ZoneSecondary {
		return h.zoneMaster(r, inventory, zone)
	}
	master, err := h.bind.ReadSecondaryFile(r.Context(), inventory.WorkingDirectory, zone)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, errSecondaryCopyMissing
	}
	if err != nil {
		return nil, err
	}
	return master, master.Validate()
}

var errSecondaryCopyMissing = errors.New("secondary transfer copy is missing")

func (h *handler) zoneRecordsData(r *http.Request, inventory *bind.Inventory, zone bind.Zone, query string, page int) pages.ZoneRecordsData {
	secondary := zone.Type == namedzone.ZoneSecondary
	data := pages.ZoneRecordsData{
		Query: query, CanEdit: !secondary && h.canEditZones(r), Secondary: secondary,
		Dynamic: zone.IsDynamicPrimary(),
	}
	if data.CanEdit && zone.IsStaticPrimary() {
		data.SourceURL = zoneSourcePath(zone.ID, "", 0)
	}
	master, err := h.readableZoneMaster(r, inventory, zone)
	if err != nil {
		data.Problem = h.draftProblem(r, err, "BindMasterUnavailable")
		return data
	}
	if secondary {
		data.CopySerial = master.SOASerial()
	}
	data.ExportURL = zonePath(layouts.ZoneExportPath, zone.ID, string(zone.Type))
	offset := (page - 1) * zoneRecordPageSize
	term := strings.ToLower(query)
	for _, set := range master.RRsets() {
		row := rrsetRow(set)
		row.ReadOnly = data.Dynamic && !bind.DynamicRRsetEditable(row.Type)
		if !bindMatch(term, row.Owner, row.TypeName(), strconv.FormatUint(uint64(row.TTL), 10)) &&
			!bindMatch(term, row.RData...) {
			continue
		}
		if data.Total >= offset && len(data.Rows) < zoneRecordPageSize {
			data.Rows = append(data.Rows, row)
		}
		data.Total++
	}
	detail := zoneDetailPath(zone.ID, string(zone.Type))
	if page > 1 {
		data.PrevURL = zoneRecordsResultPath(detail, query, page-1)
	}
	if offset+zoneRecordPageSize < data.Total {
		data.NextURL = zoneRecordsResultPath(detail, query, page+1)
	}
	return data
}

func rrsetRow(set bind.RRset) pages.RRsetRow {
	row := pages.RRsetRow{RRsetKey: set.RRsetKey, TTL: set.Records[0].RR.Header().Ttl}
	for _, record := range set.Records {
		row.RData = append(row.RData, record.RData())
	}
	return row
}

func (h *handler) rrsetEditor(w http.ResponseWriter, r *http.Request) {
	inventory, zone, query := h.lookupZone(w, r, journal.ViewPage)
	if inventory == nil {
		return
	}
	if zone.InView != nil {
		h.sharedZoneEditor(w, r, inventory, zone)
		return
	}
	master, err := h.zoneMaster(r, inventory, zone)
	status := http.StatusOK
	data := pages.RRsetEditorData{Zone: h.zoneRow(r, zone), Dynamic: zone.IsDynamicPrimary()}
	if zone.IsStaticPrimary() {
		data.SourceURL = zoneSourcePath(zone.ID, "", 0)
	}
	if err != nil {
		data.Problem = h.draftProblem(r, err, "BindMasterUnavailable")
		status = http.StatusUnprocessableEntity
	} else if data.Rows, err = selectedRRsets(master, query["rrset"], data.Dynamic); err != nil {
		data.Problem.Message = "BindRRsetSelectionInvalid"
		if errors.Is(err, bind.ErrDynamicRecord) {
			data.Problem.Message = "BindDynamicRecord"
		}
		status = http.StatusUnprocessableEntity
	}
	section := layouts.ZonesSection()
	section.Title = "BindRRsetEdit"
	page := h.applicationPage(r, section, status, "")
	page.Canonical = h.base.String() + zonePath(layouts.ZoneRecordsPath, zone.ID, string(zone.Type))
	_ = renderDocument(w, r, page.Locale, status, pages.RRsetEditor(page, data))
}

func selectedRRsets(master *bind.MasterFile, keys []string, dynamic bool) ([]pages.RRsetRow, error) {
	if len(keys) > zoneRecordPageSize {
		return nil, bind.ErrDraftLimit
	}
	if len(keys) == 0 {
		return nil, nil
	}
	selected := make(map[string]int, len(keys))
	for i, key := range keys {
		if _, exists := selected[key]; exists {
			return nil, bind.ErrRRsetChange
		}
		selected[key] = i
	}
	rows := make([]pages.RRsetRow, len(keys))
	count := 0
	for _, set := range master.RRsets() {
		row := pages.RRsetRow{RRsetKey: set.RRsetKey}
		if i, ok := selected[row.FormKey()]; ok {
			if dynamic && !bind.DynamicRRsetEditable(row.Type) {
				return nil, bind.ErrDynamicRecord
			}
			rows[i] = rrsetRow(set)
			count++
		}
	}
	if count != len(keys) {
		return nil, bind.ErrRRsetChange
	}
	return rows, nil
}

// rrsetChanges is the presentation decoder. Typed fields can produce the same
// DraftChange without changing preview, confirmation or activation.
func rrsetChanges(id bind.ZoneID, fields url.Values) ([]bind.RRsetChange, error) {
	rows := fields["rrset-row"]
	if len(rows) == 0 || len(rows) > zoneRecordPageSize+pages.NewRRsetRows {
		return nil, bind.ErrDraftChange
	}
	var changes []bind.RRsetChange
	for i, n := range rows {
		if n != strconv.Itoa(i) {
			return nil, bind.ErrDraftChange
		}
		field := func(name string) string { return fields.Get("rrset-" + n + "-" + name) }
		original, owner, recordType := field("original"), strings.TrimSpace(field("owner")), strings.TrimSpace(field("type"))
		raw, editorType := strings.TrimSpace(field("rdata")), field("editor-type")
		if original == "" && owner == "" && recordType == "" && raw == "" && editorType == "" {
			continue
		}
		var old bind.RRsetKey
		if original != "" {
			typ, name, ok := strings.Cut(original, ":")
			if !ok {
				return nil, bind.ErrRRsetChange
			}
			var err error
			old, err = parseRRsetKey(id, name, typ)
			if err != nil {
				return nil, err
			}
			if field("remove") == "yes" {
				changes = append(changes, bind.RRsetChange{RRsetKey: old})
				continue
			}
		}
		input, typed := bind.TypedRRsetInput(editorType)
		if typed {
			recordType = input.Type
		} else if editorType != "" && editorType != "syntax" {
			return nil, bind.ErrRRsetChange
		}
		key, err := parseRRsetKey(id, owner, recordType)
		if err != nil {
			return nil, err
		}
		ttl, err := strconv.ParseUint(field("ttl"), 10, 31)
		if err != nil {
			return nil, &bind.RRsetFieldError{Field: "ttl"}
		}
		if original != "" && key != old {
			changes = append(changes, bind.RRsetChange{RRsetKey: old})
		}
		var rdata []string
		if typed {
			rdata, err = typedRRsetRecords(input, id.Name, "rrset-"+n+"-", fields)
			if err != nil {
				return nil, err
			}
		} else {
			for line := range strings.SplitSeq(raw, "\n") {
				if line = strings.TrimSpace(line); line != "" {
					rdata = append(rdata, line)
				}
			}
		}
		if len(rdata) == 0 {
			return nil, &bind.RRsetFieldError{Field: "data"}
		}
		changes = append(changes, bind.RRsetChange{RRsetKey: key, TTL: uint32(ttl), RData: rdata})
	}
	if len(changes) == 0 {
		return nil, bind.ErrDraftChange
	}
	return changes, nil
}

func typedRRsetRecords(input bind.RRsetInput, origin, prefix string, fields url.Values) ([]string, error) {
	columns := make([][]string, len(input.Fields))
	for i, field := range input.Fields {
		columns[i] = fields[prefix+input.Type+"-"+field.Name]
		if len(columns[i]) != len(columns[0]) {
			return nil, bind.ErrRRsetChange
		}
	}
	values := make([]string, len(columns))
	var records []string
	for row := range columns[0] {
		blank := true
		for column := range columns {
			values[column] = columns[column][row]
			blank = blank && strings.TrimSpace(values[column]) == ""
		}
		if blank {
			continue
		}
		data, err := input.RData(origin, values)
		if err != nil {
			return nil, err
		}
		records = append(records, data)
	}
	return records, nil
}

func parseRRsetKey(zone bind.ZoneID, owner, typeField string) (bind.RRsetKey, error) {
	recordType, covers, _ := strings.Cut(typeField, "/")
	return bind.NewRRsetKey(zone, owner, recordType, covers)
}

func (h *handler) exportZone(w http.ResponseWriter, r *http.Request) {
	inventory, zone, _ := h.lookupZone(w, r, journal.ExportZone)
	if inventory == nil {
		return
	}
	actor := requestIdentity(r).user.ID
	target := access.Object{Kind: access.Zones, ID: zone.ID.GrantID()}
	master, err := h.readableZoneMaster(r, inventory, zone)
	if err != nil {
		h.audit(r, actor, target, journal.ExportZone, journal.Failed)
		h.requestError(w, r, http.StatusUnprocessableEntity, h.draftProblem(r, err, "BindMasterUnavailable").Message)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": zoneExportFilename(zone.ID.Name),
	}))
	var writeErr error
	for _, set := range master.RRsets() {
		for _, record := range set.Records {
			if _, writeErr = fmt.Fprintln(w, record.RR.String()); writeErr != nil {
				h.audit(r, actor, target, journal.ExportZone, journal.Failed)
				return
			}
		}
	}
	h.audit(r, actor, target, journal.ExportZone, journal.Succeeded)
}

func zoneExportFilename(name string) string {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 180 || strings.ContainsFunc(name, func(r rune) bool {
		return r != '.' && r != '-' && r != '_' &&
			(r < '0' || r > '9') && (r < 'a' || r > 'z')
	}) {
		return "zone.db"
	}
	return name + ".db"
}
