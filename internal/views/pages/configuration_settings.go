package pages

import (
	"github.com/dlukt/bind-admin/internal/bind"
	"github.com/dlukt/bind-admin/internal/localize"
	"github.com/dlukt/bind-admin/internal/views/layouts"
)

type ConfigurationSettingsData struct {
	Settings  *bind.ConfigSettings
	Scope     int
	Index     int
	Row       *bind.ConfigSetting
	Revision  string
	SourceURL string
	Problem   BindProblem
}

const configurationSettingsSubmit = "if (!$_zonePreviewBusy && !$_zoneActivateBusy) { $_zoneDraftChanged = false; @post('" + layouts.ConfigurationSettingsPreviewPath + "', {contentType: 'form', retry: 'never', openWhenHidden: true}) }"

func configScopeLabel(locale localize.Locale, scope bind.ConfigSettingScope) string {
	label := locale.Text("BindSettingScope." + scope.Kind)
	switch scope.Kind {
	case bind.ConfigViewScope:
		return label + " " + scope.Name + " (" + scope.Class + ")"
	case bind.ConfigZoneScope:
		return label + " " + scope.Name + " (" + scope.View + "/" + scope.Class + ")"
	case bind.ConfigACLScope, bind.ConfigTLSScope:
		return label + " " + scope.Name
	default:
		return label
	}
}

type configSettingGroup struct {
	Name string
	Rows []int
}

func configSettingGroups(scope bind.ConfigSettingScope) []configSettingGroup {
	var groups []configSettingGroup
	for i, row := range scope.Settings {
		if len(groups) == 0 || groups[len(groups)-1].Name != row.Group {
			groups = append(groups, configSettingGroup{Name: row.Group})
		}
		group := &groups[len(groups)-1]
		group.Rows = append(group.Rows, i)
	}
	return groups
}
