package layouts

import (
	"github.com/a-h/templ"
	"github.com/dlukt/bind-admin/components/icon"
	"github.com/dlukt/bind-admin/internal/localize"
)

const applicationName = "BIND Admin"

const ConfigurationPath = "/configuration"
const ConfigurationSourcePath = ConfigurationPath + "/source"
const ConfigurationPreviewPath = ConfigurationPath + "/preview"
const ConfigurationActivatePath = ConfigurationPath + "/activate"
const AdministrationPath = "/administration"
const JournalPath = "/journal"
const ZoneDetailPath = "/zones/detail"
const ZoneDSExportPath = "/zones/dnssec/ds"
const ZoneDNSSECOperationPath = "/zones/dnssec/"
const CatalogZonesPath = "/zones/catalogs"
const ZoneCreatePath = "/zones/new"
const ZoneImportPath = "/zones/import"
const ZoneExportPath = "/zones/export"
const ZoneRecordsPath = "/zones/records"
const ZoneSourcePath = "/zones/source"
const ClassicZoneCreatePath = "/zones/classic/new"
const ClassicZoneEditPath = "/zones/classic/edit"
const SecondaryCreatePath = "/zones/secondary/new"
const SecondaryEditPath = "/zones/secondary/edit"
const ZoneTransferPath = "/zones/transfer/"
const DraftPreviewPath = "/zones/preview"
const DraftActivatePath = "/zones/activate"
const OperationsPath = "/operations"
const ServiceControlPath = OperationsPath + "/service/"
const ConfigurationCheckPath = OperationsPath + "/check"
const ReconfigurePath = OperationsPath + "/reconfigure"
const ReloadZonePath = OperationsPath + "/reload"
const CacheControlPath = OperationsPath + "/cache/"
const DNSDiagnosticPath = OperationsPath + "/dns"

func AdministrationSection() Section {
	return Section{
		Path: AdministrationPath, Title: "Administration", Icon: icon.UsersRound,
		Description: "AdministrationDescription",
	}
}

type Section struct {
	Path        string
	Title       string
	Description string
	Icon        func(...icon.Props) templ.Component
}

func ConfigurationSection() Section {
	return Section{Path: ConfigurationPath, Title: "Configuration", Icon: icon.Settings2, Description: "ConfigurationDescription"}
}

func ZonesSection() Section {
	return Section{Path: "/zones", Title: "Zones", Icon: icon.Globe, Description: "ZonesDescription"}
}

func OperationsSection() Section {
	return Section{Path: OperationsPath, Title: "Operations", Icon: icon.Activity, Description: "OperationsDescription"}
}

func Sections() []Section {
	return []Section{
		{Path: "/", Title: "Overview", Icon: icon.LayoutDashboard},
		ConfigurationSection(),
		ZonesSection(),
		OperationsSection(),
		AdministrationSection(),
		{Path: JournalPath, Title: "Journal", Icon: icon.History},
	}
}

type ApplicationPage struct {
	Canonical        string
	Locale           localize.Locale
	Section          Section
	Sections         []Section
	Theme            string
	SidebarCollapsed bool
	Navigate         bool
	Message          string
	MessageIsError   bool
	CSRF             string
	// AccountAction optionally renders a signed-in account menu item.
	AccountAction templ.Component
}

func (p ApplicationPage) Title() string {
	return p.Locale.Text(p.Section.Title)
}

type preferenceGroup struct {
	Name     string
	Label    string
	Selected string
	Options  []preferenceOption
}

type preferenceOption struct {
	Value string
	Label string
	Lang  string
}

func (p ApplicationPage) preferenceGroups() []preferenceGroup {
	return []preferenceGroup{
		{
			Name: "language", Label: p.Locale.Text("Language"), Selected: p.Locale.Language,
			Options: []preferenceOption{
				{Value: "en", Label: "English", Lang: "en"},
				{Value: "de", Label: "Deutsch", Lang: "de"},
			},
		},
		{
			Name: "theme", Label: p.Locale.Text("Appearance"), Selected: p.Theme,
			Options: []preferenceOption{
				{Value: "light", Label: p.Locale.Text("AppearanceLight")},
				{Value: "dark", Label: p.Locale.Text("AppearanceDark")},
				{Value: "system", Label: p.Locale.Text("AppearanceSystem")},
			},
		},
	}
}

func sectionLinkAttrs(section Section, page ApplicationPage) templ.Attributes {
	attrs := templ.Attributes{"aria-label": page.Locale.Text(section.Title)}
	if section.Path == page.Section.Path {
		attrs["aria-current"] = "page"
	}
	return attrs
}

func optionAttrs(option preferenceOption) templ.Attributes {
	if option.Lang != "" {
		return templ.Attributes{"lang": option.Lang}
	}
	return nil
}
