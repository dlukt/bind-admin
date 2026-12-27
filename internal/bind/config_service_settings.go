package bind

import "strings"

var (
	allowTransferSpec = configSettingSpec{name: "allow-transfer", group: "transfers", format: ConfigTransferSetting, scopes: globalAndView}
	allowUpdateSpec   = configSettingSpec{name: "allow-update", group: "updates", format: ConfigAddressSetting, scopes: globalAndView}
	updateForwardSpec = configSettingSpec{name: "allow-update-forwarding", group: "updates", format: ConfigAddressSetting, scopes: globalAndView}
	updatePolicySpec  = configSettingSpec{name: "update-policy", group: "updates", format: ConfigUpdatePolicySetting}
	keyFileSpec       = configSettingSpec{name: "key", group: "tsig", format: ConfigReferenceSetting}
	logChannelSpec    = configSettingSpec{name: "channel", group: "logging", format: ConfigLogChannelSetting}
	logCategorySpec   = configSettingSpec{name: "category", group: "logging", format: ConfigLogCategorySetting}
	statisticSpec     = configSettingSpec{name: "inet", group: "statistics", format: ConfigStatisticSetting}
)

func (s *ConfigSettings) addZonePolicyScopes(statements []configStatement, view, class string, inherited OptionSet) {
	for _, stmt := range statements {
		if stmt.keyword != "zone" || !plainBlock(stmt) {
			continue
		}
		name, zoneClass, err := blockIdentity(stmt)
		if err != nil {
			continue
		}
		if zoneClass == "" {
			zoneClass = class
		}
		declared := collectOptions(stmt.body)
		kind, err := declared.single("type")
		if err != nil || kind == nil || len(declared["in-view"]) != 0 {
			continue
		}
		value, _ := kind.statement.word()
		var rows []ConfigSetting
		switch strings.ToLower(value) {
		case "master", "primary":
			rows = append(rows, s.optionSettings(allowTransferSpec, declared, inherited, stmt.close)...)
			rows = append(rows, s.optionSettings(allowUpdateSpec, declared, inherited, stmt.close)...)
			rows = append(rows, s.optionSettings(updatePolicySpec, declared, nil, stmt.close)...)
			rows = append(rows, s.optionSettings(dnssecPolicySpec, declared, inherited, stmt.close)...)
		case "slave", "secondary":
			rows = append(rows, s.optionSettings(allowTransferSpec, declared, inherited, stmt.close)...)
			rows = append(rows, s.optionSettings(updateForwardSpec, declared, inherited, stmt.close)...)
			rows = append(rows, s.optionSettings(dnssecPolicySpec, declared, inherited, stmt.close)...)
		case "mirror":
			rows = append(rows, s.optionSettings(allowTransferSpec, declared, nil, stmt.close)...)
			rows = append(rows, s.optionSettings(updateForwardSpec, declared, inherited, stmt.close)...)
		default:
			continue
		}
		s.Scopes = append(s.Scopes, ConfigSettingScope{
			Kind: ConfigZoneScope, Name: name, View: view, Class: zoneClass, Source: stmt.source(), Settings: rows,
		})
	}
}

func (s *ConfigSettings) addServiceSettings(end configPosition) {
	logging := ConfigSettingScope{Kind: ConfigLoggingScope, Source: end.file.source(end.offset, end.offset)}
	statistics := ConfigSettingScope{Kind: ConfigStatisticsScope, Source: logging.Source}
	logAt, statsAt := end, end
	for _, stmt := range s.scan.statements {
		switch {
		case stmt.keyword == "logging" && plainBlock(stmt):
			logging.Source, logAt = stmt.source(), stmt.close
			for _, child := range stmt.body {
				switch child.keyword {
				case "channel":
					logging.Settings = append(logging.Settings, s.namedSetting(logChannelSpec, child))
				case "category":
					logging.Settings = append(logging.Settings, s.namedSetting(logCategorySpec, child))
				}
			}
		case stmt.keyword == "statistics-channels" && plainBlock(stmt):
			// BIND can declare multiple blocks. Use the first insertion point.
			if statsAt == end {
				statistics.Source, statsAt = stmt.source(), stmt.close
			}
			for _, child := range stmt.body {
				if child.keyword == "inet" {
					statistics.Settings = append(statistics.Settings, s.configuredSetting(statisticSpec, child))
				}
			}
		case stmt.keyword == "tls" && plainBlock(stmt):
			name, ok := configBlockName(stmt)
			if ok {
				s.Scopes = append(s.Scopes, s.tlsSettings(stmt, name))
			}
		}
	}
	logging.Settings = append(logging.Settings, s.newSetting(logChannelSpec, logAt), s.newSetting(logCategorySpec, logAt))
	statistics.Settings = append(statistics.Settings, s.newSetting(statisticSpec, statsAt))
	// Even without a statistics library, retain the locations of existing channels.
	s.Scopes = append(s.Scopes, logging)
	if s.Statistics || statsAt != end {
		s.Scopes = append(s.Scopes, statistics)
	}
	tlsFile := s.newSetting(configSettingSpec{name: "tls", group: "tls", format: ConfigReferenceSetting}, end)
	s.Scopes = append(s.Scopes,
		ConfigSettingScope{Kind: ConfigTSIGScope, Source: tlsFile.Source, Settings: s.keySettings(s.scan.statements, end)},
		ConfigSettingScope{Kind: ConfigNewTLSScope, Source: tlsFile.Source, Settings: []ConfigSetting{tlsFile}},
	)
}

func (s *ConfigSettings) keySettings(statements []configStatement, at configPosition) []ConfigSetting {
	var rows []ConfigSetting
	for _, key := range configTSIGDeclarations(statements) {
		row := s.configuredSetting(configSettingSpec{name: "algorithm", group: "tsig", format: ConfigStringSetting}, key.algorithm)
		row.Label = key.name
		rows = append(rows, row)
	}
	return append(rows, s.newSetting(keyFileSpec, at))
}

func (s *ConfigSettings) tlsSettings(stmt configStatement, name string) ConfigSettingScope {
	declared := collectOptions(stmt.body)
	var rows []ConfigSetting
	for _, spec := range []configSettingSpec{
		{name: "protocols", group: "tls", format: ConfigListSetting},
		{name: "remote-hostname", group: "tls", format: ConfigStringSetting},
		{name: "prefer-server-ciphers", group: "tls", format: ConfigChoiceSetting, choices: []string{"yes", "no"}},
		{name: "session-tickets", group: "tls", format: ConfigChoiceSetting, choices: []string{"yes", "no"}},
		{name: "ciphers", group: "tls", format: ConfigStringSetting},
		{name: "cipher-suites", group: "tls", format: ConfigStringSetting},
	} {
		rows = append(rows, s.optionSettings(spec, declared, nil, stmt.close)...)
	}
	for _, directive := range []string{"key-file", "cert-file", "ca-file", "dhparam-file"} {
		for _, entry := range declared[directive] {
			rows = append(rows, ConfigSetting{
				Name: directive, Group: "tls", Configured: true, Source: entry.Source, SourceEditor: s.writable[entry.Source.File],
			})
		}
	}
	return ConfigSettingScope{Kind: ConfigTLSScope, Name: name, Source: stmt.source(), Settings: rows}
}

func (s *ConfigSettings) namedSetting(spec configSettingSpec, stmt configStatement) ConfigSetting {
	row := s.configuredSetting(spec, stmt)
	row.Label, _ = configBlockName(stmt)
	return row
}

func configBlockName(stmt configStatement) (string, bool) {
	token, rest, err := nextConfigToken(stmt.arguments())
	return token.value(), plainBlock(stmt) && err == nil && token.isWord() && token.value() != "" && skipTrivia(rest) == ""
}
