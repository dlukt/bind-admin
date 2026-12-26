package pages

import (
	"strconv"

	"github.com/dlukt/bind-admin/components/button"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/localize"
	"github.com/dlukt/bind-admin/internal/views/layouts"
	"github.com/miekg/dns"
)

const DraftPreviewID = "bind-draft-preview"
const NewRRsetRows = 3

type DraftPageData struct {
	Configuration bool
	Preview       *bind.DraftPreview
	Problem       BindProblem
	Confirmation  string
	CSRF          string
	BackURL       string
	ZoneURL       string
	TransactionID string
	Activation    *bind.DraftActivation
	Failure       *bind.DraftActivationError
}

func (d DraftPageData) activatePath() string {
	if d.Configuration {
		return layouts.ConfigurationActivatePath
	}
	return layouts.DraftActivatePath
}

func draftActivationMessage(locale localize.Locale, outcome string, configuration bool) string {
	if configuration && (outcome == "active" || outcome == "restored") {
		return locale.Text("BindConfigurationDraftOutcome." + outcome)
	}
	return locale.Text("BindDraftOutcome." + outcome)
}

type ZoneDeclarationData struct {
	Import  bool
	Views   []bind.DraftView
	Problem BindProblem
}

type ZoneRecordsData struct {
	Query      string
	Total      int
	Rows       []RRsetRow
	Problem    BindProblem
	CanEdit    bool
	ExportURL  string
	PrevURL    string
	NextURL    string
	Secondary  bool
	CopySerial *uint32
}

type RRsetRow struct {
	bind.RRsetKey
	TTL   uint32
	RData []string
}

type RRsetEditorData struct {
	Zone    ZoneRow
	Rows    []RRsetRow
	Problem BindProblem
}

func (row RRsetRow) TypeName() string {
	name := dns.Type(row.Type).String()
	if row.Covers != 0 {
		return name + "/" + dns.Type(row.Covers).String()
	}
	return name
}

func (row RRsetRow) FormKey() string { return row.TypeName() + ":" + row.Owner }

func zoneViewOption(view bind.DraftView) string { return view.Name + "/" + view.Class }

func rrsetField(row int, field string) string { return "rrset-" + strconv.Itoa(row) + "-" + field }

const previewDraftSubmit = "if (!$_zonePreviewBusy && !$_zoneActivateBusy) { $_zoneDraftChanged = false; @post('" + layouts.DraftPreviewPath + "', {contentType: 'form', retry: 'never', openWhenHidden: true}) }"
const activateDraftSubmit = "if (!$_zoneActivateBusy && !$_zonePreviewBusy && !$_zoneDraftChanged) @post(el.action, {contentType: 'form', retry: 'never', openWhenHidden: true})"

func draftButton(removing bool) button.Variant {
	if removing {
		return button.VariantDestructive
	}
	return button.VariantDefault
}

func rrsetEditorType(row RRsetRow) string {
	if row.Type == 0 {
		return ""
	}
	return row.TypeName()
}

const draftFeedbackEvent = `
const mode = evt.detail.el.dataset.zoneDraftRequest;
if (mode) {
	switch (evt.detail.type) {
		case 'started':
			$_zoneDraftRequestFailed = false;
			el.textContent = mode === 'preview' ? el.dataset.previewing : el.dataset.applying;
			break;
		case 'error':
		case 'retries-failed':
			$_zoneDraftRequestFailed = true;
			if (mode === 'preview') $_zoneDraftChanged = true;
			el.textContent = el.dataset.failed;
			break;
		case 'finished':
			if (!$_zoneDraftRequestFailed) {
				el.textContent = '';
				document.getElementById('bind-draft-preview')?.focus();
			}
	}
}`

func draftEffect(locale localize.Locale, declaration bind.DraftDeclaration) string {
	if declaration == "" {
		return locale.Text("BindDraftEffect.records")
	}
	return locale.Text("BindDraftEffect." + string(declaration))
}

func draftRemovesZone(preview *bind.DraftPreview) bool {
	for _, zone := range preview.Zones {
		if zone.Declaration == bind.DraftRemove {
			return true
		}
	}
	return false
}

func draftSerial(serial *uint32) string {
	if serial == nil {
		return "—"
	}
	return strconv.FormatUint(uint64(*serial), 10)
}
