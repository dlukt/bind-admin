package layouts

import (
	"net/url"
	"strconv"
)

const ConfigurationSettingsPath = ConfigurationPath + "/settings"
const ConfigurationSettingsPreviewPath = ConfigurationSettingsPath + "/preview"

func ConfigurationSettingsURL(scope, setting int) string {
	query := url.Values{"scope": {strconv.Itoa(scope)}}
	if setting >= 0 {
		query.Set("setting", strconv.Itoa(setting))
	}
	return ConfigurationSettingsPath + "?" + query.Encode()
}
