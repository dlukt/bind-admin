package http

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"

	"github.com/dlukt/bind-admin/internal/access"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/journal"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/dlukt/bind-admin/internal/views/pages"
)

func (h *handler) zoneDNSSECData(r *http.Request, zone, live bind.Zone, status bind.ZoneStatus) *pages.ZoneDNSSECData {
	canOperate := zone.InView == nil && h.canOperateZone(r, zone.ID)
	showSigning := live.InlineSigning || status.Signed || status.KeyMode == "automatic" || status.KeyMode == "on command"
	if !live.SupportsDNSSECStatus() || (!showSigning && !canOperate) {
		return nil
	}
	data := &pages.ZoneDNSSECData{ShowSigning: showSigning}
	if status.Signed {
		data.ExportURL = zonePath(layouts.ZoneDSExportPath, zone.ID, string(zone.Type))
	}
	var tasks sync.WaitGroup
	tasks.Go(func() {
		keys, err := h.bind.DNSSECKeyStatus(r.Context(), live)
		data.PolicyStatus = keys
		data.PolicyProblem = dnssecProblem(err, "BindDNSSECKeysUnavailable")
		if err == nil && canOperate {
			data.Operations, err = h.bind.DNSSECOperationOptions(r.Context(), live, keys)
			data.OperationsProblem = dnssecProblem(err, "BindDNSSECOperationUnavailable")
		}
	})
	if showSigning {
		tasks.Go(func() {
			signing, err := h.bind.DNSSECSigningStatus(r.Context(), live)
			data.Signing = signing
			data.SigningProblem = dnssecProblem(err, "BindDNSSECSigningUnavailable")
		})
	}
	tasks.Wait()
	return data
}

func (h *handler) exportZoneDS(w http.ResponseWriter, r *http.Request) {
	inventory, zone, _ := h.lookupZone(w, r, journal.ExportDS)
	if inventory == nil {
		return
	}
	actor := requestIdentity(r).user.ID
	target := access.Object{Kind: access.Zones, ID: zone.ID.GrantID()}
	live := zone
	if zone.InView != nil {
		source, ok := h.readSharedZone(r, inventory, zone)
		if !ok {
			h.audit(r, actor, target, journal.ExportDS, journal.Forbidden)
			h.requestError(w, r, http.StatusForbidden, "BindSharedStatusDenied")
			return
		}
		live = source
	}
	records, err := h.bind.ExportDS(r.Context(), inventory, live)
	if err != nil {
		status := http.StatusServiceUnavailable
		switch {
		case errors.Is(err, bind.ErrDNSSECZone), errors.Is(err, bind.ErrDNSSECUnsigned),
			errors.Is(err, bind.ErrDraftDNSTarget), errors.Is(err, bind.ErrDNSSECNoDSKeys):
			status = http.StatusUnprocessableEntity
		case errors.Is(err, bind.ErrDraftDNSAnswer), errors.Is(err, bind.ErrZoneStatusChanged):
			status = http.StatusConflict
		}
		h.audit(r, actor, target, journal.ExportDS, journal.Failed)
		h.requestError(w, r, status, dnssecProblem(err, "BindDNSSECExportUnavailable"))
		return
	}
	filename := strings.TrimSuffix(zoneExportFilename(zone.ID.Name), ".db") + ".ds"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	for _, record := range records {
		if _, err := fmt.Fprintf(w, "%s %s DS %d %d %d %s\n", record.Hdr.Name, live.ID.Class,
			record.KeyTag, record.Algorithm, record.DigestType, record.Digest); err != nil {
			h.audit(r, actor, target, journal.ExportDS, journal.Failed)
			return
		}
	}
	h.audit(r, actor, target, journal.ExportDS, journal.Succeeded)
}

func dnssecProblem(err error, fallback string) string {
	switch {
	case errors.Is(err, bind.ErrDNSSECZone), errors.Is(err, bind.ErrZoneStatusTarget):
		return "BindDNSSECZoneUnsupported"
	case errors.Is(err, bind.ErrDNSSECNoPolicy):
		return "BindDNSSECNoPolicy"
	case errors.Is(err, bind.ErrDNSSECUnsigned):
		return "BindDNSSECExportUnsigned"
	case errors.Is(err, bind.ErrDraftDNSTarget):
		return "BindDNSSECExportNoTarget"
	case errors.Is(err, bind.ErrDraftDNSAnswer):
		return "BindDNSSECExportWrongAnswer"
	case errors.Is(err, bind.ErrDNSSECNoDSKeys):
		return "BindDNSSECExportNoKeys"
	case errors.Is(err, bind.ErrZoneStatusChanged):
		return "BindZoneStatusChanged"
	default:
		return bindProblemMessage(err, fallback)
	}
}
