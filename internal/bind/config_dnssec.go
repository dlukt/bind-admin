package bind

const (
	dnssecPolicyDirective     = "dnssec-policy"
	ConfigDNSSECPolicySetting = "dnssec-policy-block"
	ConfigDNSSECPolicyScope   = "dnssec-policies"
	ConfigTrustAnchorsScope   = "trust-anchors"
)

var (
	dnssecPolicySpec      = configSettingSpec{name: dnssecPolicyDirective, group: "dnssec", format: ConfigStringSetting, scopes: globalAndView}
	dnssecPolicyBlockSpec = configSettingSpec{name: dnssecPolicyDirective, group: "dnssec", format: ConfigDNSSECPolicySetting}
	trustAnchorsSpec      = configSettingSpec{name: "trust-anchors", group: "dnssec", format: ConfigListSetting, scopes: viewSetting, repeat: true}
)

func (s *ConfigSettings) addDNSSECSettings(end configPosition) {
	source := end.file.source(end.offset, end.offset)
	policies := ConfigSettingScope{Kind: ConfigDNSSECPolicyScope, Source: source}
	for _, stmt := range s.scan.statements {
		if stmt.keyword == dnssecPolicyDirective {
			policies.Settings = append(policies.Settings, s.namedSetting(dnssecPolicyBlockSpec, stmt))
		}
	}
	policies.Settings = append(policies.Settings, s.newSetting(dnssecPolicyBlockSpec, end))
	s.Scopes = append(s.Scopes, policies, ConfigSettingScope{
		Kind: ConfigTrustAnchorsScope, Source: source,
		Settings: s.optionSettings(trustAnchorsSpec, collectOptions(s.scan.statements), nil, end),
	})
}
