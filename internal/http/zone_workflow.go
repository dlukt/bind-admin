package http

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
	"github.com/miekg/dns"
)

const zoneFormLimit = 1 << 20

var (
	errMasterAddress = errors.New("invalid initial nameserver address")
	errMasterHost    = errors.New("invalid initial SOA DNS name")
)

func (h *handler) registerZoneWorkflow(mux *http.ServeMux) {
	edit := endpoint{rule: draftPreviewAccess.rule, action: journal.ViewPage}
	mux.HandleFunc("GET "+layouts.ZoneCreatePath, h.authorize(edit, h.zoneDeclaration(false)))
	mux.HandleFunc("GET "+layouts.ZoneImportPath, h.authorize(edit, h.zoneDeclaration(true)))
	mux.HandleFunc("GET "+layouts.ClassicZoneCreatePath, h.authorize(edit, h.createClassicZone))
	mux.HandleFunc("GET "+layouts.ClassicZoneEditPath, h.authorize(edit, h.editClassicZone))
	mux.HandleFunc("GET "+layouts.SecondaryCreatePath, h.authorize(edit, h.createSecondary))
	mux.HandleFunc("GET "+layouts.SecondaryEditPath, h.authorize(edit, h.editSecondary))
	mux.HandleFunc("GET "+layouts.ZoneRecordsPath, h.authorize(edit, h.rrsetEditor))
	mux.HandleFunc("GET "+layouts.ZoneSourcePath, h.authorize(edit, h.zoneSourceEditor))
	mux.HandleFunc("GET "+layouts.ZoneExportPath, h.authorize(endpoint{
		rule: sectionAccess["/zones"], action: journal.ExportZone,
	}, h.exportZone))
	mux.HandleFunc("POST "+draftPreviewPath, h.authorize(draftPreviewAccess, h.previewDraft))
	mux.HandleFunc("POST "+layouts.DraftActivatePath, h.authorize(draftActivateAccess, h.activateDraft))
}

func (h *handler) canEditZones(r *http.Request) bool {
	return h.grants.Allows(requestIdentity(r).user, draftPreviewAccess.rule)
}

func (h *handler) zoneDeclaration(importing bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		inventory, problem := h.bindInventory(r)
		data := pages.ZoneDeclarationData{Import: importing, Problem: problem}
		section := layouts.ZonesSection()
		section.Title = "BindZoneCreate"
		if importing {
			section.Title = "BindZoneImport"
		}
		status := http.StatusOK
		if inventory == nil {
			status = http.StatusServiceUnavailable
		} else {
			for _, view := range inventory.Views {
				data.Views = append(data.Views, bind.DraftView{Name: view.Name, Class: view.Class})
			}
		}
		page := h.applicationPage(r, section, status, "")
		page.Canonical = h.canonical(r.URL.Path)
		_ = renderDocument(w, r, page.Locale, status, pages.ZoneDeclaration(page, data))
	}
}

func browserDraftChanges(fields url.Values) ([]bind.DraftChange, string, error) {
	mode, name := fields.Get("editor"), fields.Get("name")
	if declaration := bind.DraftDeclaration(mode); declaration.IsClassic() {
		return classicDraftChanges(fields, declaration)
	}
	if bind.DraftDeclaration(mode).IsSecondary() {
		return secondaryDraftChanges(fields)
	}
	view, class := fields.Get("view"), fields.Get("class")
	back := "/zones"
	if mode == "create" || mode == "import" {
		back = layouts.ZoneCreatePath
		if mode == "import" {
			back = layouts.ZoneImportPath
		}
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
	change := bind.DraftChange{Zone: id}
	switch mode {
	case "create", "import":
		change.Declaration = bind.DraftDeclaration(mode)
		change.ConfigPath = strings.TrimSpace(fields.Get("config-path"))
		change.MasterFile = strings.TrimSpace(fields.Get("master-file"))
		if change.MasterFile == "" || !validBindQuery(change.MasterFile, 4096) || !validBindQuery(change.ConfigPath, 4096) {
			return nil, back, bind.ErrDraftChange
		}
		if change.Declaration == bind.DraftCreate {
			change.MasterText, err = initialZoneMaster(id, fields.Get("nameserver"), fields.Get("contact"), fields.Get("address"))
		}
	case "remove":
		back, change.Declaration = zoneDetailPath(id, "primary"), bind.DraftRemove
	case "rrsets":
		back = zoneDetailPath(id, "primary")
		change.RRsets, err = rrsetChanges(id, fields)
	case "master-source":
		back = zoneSourcePath(id, "", 0)
		change.MasterSource, err = masterSourceChange(fields)
	default:
		err = bind.ErrDraftChange
	}
	if err != nil {
		return nil, back, err
	}
	return []bind.DraftChange{change}, back, nil
}

// initialZoneMaster supplies the apex records for a newly managed zone.
func initialZoneMaster(id bind.ZoneID, nameserver, contact, address string) (string, error) {
	ns, err := masterHost(nameserver)
	if err != nil {
		return "", err
	}
	rname, err := masterHost(contact)
	if err != nil {
		return "", err
	}
	text := fmt.Sprintf("$TTL 300\n@ %s SOA %s %s 1 1h 15m 1w 5m\n@ %s NS %s\n",
		id.Class, ns, rname, id.Class, ns)
	if address == "" {
		return text, nil
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || ip.Zone() != "" || !dns.IsSubDomain(id.Name, ns) {
		return "", errMasterAddress
	}
	ip = ip.Unmap()
	recordType := "AAAA"
	if ip.Is4() {
		recordType = "A"
	}
	return text + fmt.Sprintf("%s %s %s %s\n", ns, id.Class, recordType, ip), nil
}

func masterHost(input string) (string, error) {
	value := strings.TrimSpace(input)
	if !validBindQuery(value, 1024) {
		return "", errMasterHost
	}
	id, err := bind.NewZoneID("", "", value)
	if err != nil || id.Name == "." {
		return "", errMasterHost
	}
	return id.Name, nil
}
