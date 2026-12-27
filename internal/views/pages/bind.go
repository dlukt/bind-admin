package pages

import (
	"strconv"
	"time"

	"github.com/dlukt/bind-admin/components/button"
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/localize"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

const (
	ServiceStatusID        = "bind-service-status"
	ConfigurationResultsID = "bind-configuration-results"
	ZoneResultsID          = "bind-zone-results"
	ZoneStatusID           = "bind-zone-status"
	BindSearchLimit        = 200
)

type BindProblem struct {
	Message string
	Field   string
	Source  bind.Source
}

type ServiceData struct {
	Version        string
	VersionProblem string
	Status         bind.ServiceStatus
	StatusProblem  string
	ShowLoadErrors bool
	LogProblem     string
	LoadErrors     []LoadErrorRow
	Logs           *OperationLogs
	Statistics     *OperationStatistics
	Systemd        *bind.SystemdStatus
	Operations     *OperationsData
}

type LoadErrorRow struct {
	Zone  ZoneRow
	Error bind.ZoneLoadError
}

type ConfigurationFilter struct {
	Query string
	Kind  string
}

type ConfigurationView struct {
	Name      string
	Class     string
	Source    bind.Source
	Implicit  bool
	Recursion string
}

type ConfigurationData struct {
	CanEdit    bool
	Filter     ConfigurationFilter
	Problem    BindProblem
	MainConfig string
	Files      []string
	SourceURLs map[string]string
	Includes   []bind.Include
	Views      []ConfigurationView
	Directives []bind.DirectiveSummary
}

type ConfigurationSourceData struct {
	Path     string
	Text     string
	Revision string
	Problem  BindProblem
}

const configurationPreviewSubmit = "if (!$_zonePreviewBusy && !$_zoneActivateBusy) { $_zoneDraftChanged = false; @post('" + layouts.ConfigurationPreviewPath + "', {contentType: 'form', retry: 'never', openWhenHidden: true}) }"

func (d ConfigurationData) count() int {
	return len(d.Files) + len(d.Includes) + len(d.Views) + len(d.Directives)
}

type ZoneFilter struct {
	Query string
	View  string
	Type  string
}

type ZonesData struct {
	CanEdit bool
	Filter  ZoneFilter
	Problem BindProblem
	Views   []string
	Types   []string
	Zones   []ZoneRow
}

type ZoneRow struct {
	ID     bind.ZoneID
	Type   string
	Source bind.Source
	URL    string
}

type ZoneDetailsData struct {
	Records          *ZoneRecordsData
	Zone             ZoneRow
	InView           ZoneRow
	Status           bind.ZoneStatus
	StatusProblem    string
	DNSSEC           *ZoneDNSSECData
	MasterFile       string
	MasterProblem    string
	InlineSource     bool
	CanRemovePrimary bool
	Options          []bind.DirectiveSummary
	Events           bind.ZoneEvents
	LogProblem       string
	SecondaryEditURL string
	ClassicEditURL   string
	CatalogURL       string
	PolicyZone       bool
	PolicySource     bind.Source
	PolicySettings   bool
	TransferActions  []bind.ZoneTransferAction
	TransferProblem  string
	CSRF             string
}

type ZoneDNSSECData struct {
	PolicyStatus      bind.DNSSECPolicyStatus
	PolicyProblem     string
	ShowSigning       bool
	Signing           []bind.DNSSECSigningRecord
	SigningProblem    string
	ExportURL         string
	Operations        []bind.DNSSECOperationOption
	OperationsProblem string
}

func sourceLocation(source bind.Source) string {
	return source.File + ":" + strconv.Itoa(source.Line) + ":" + strconv.Itoa(source.Column)
}

func boolLabel(locale localize.Locale, value bool) string {
	if value {
		return locale.Text("BindYes")
	}
	return locale.Text("BindNo")
}

func bindTime(locale localize.Locale, at time.Time) string {
	if locale.Language == "de" {
		return at.Format("02.01.2006 15:04:05 UTC")
	}
	return at.Format("2006-01-02 15:04:05 UTC")
}

func systemdButtonVariant(action bind.ServiceAction) button.Variant {
	if action == bind.StopService || action == bind.RestartService {
		return button.VariantDestructive
	}
	return button.VariantDefault
}

func sharedSystemdProblem(checks []bind.SystemdActionStatus) bind.SystemdProblem {
	for _, check := range checks[1:] {
		if check.Problem != checks[0].Problem {
			return ""
		}
	}
	return checks[0].Problem
}
