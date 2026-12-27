package bind

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrConfigSettingTarget      = errors.New("configuration setting cannot be edited in a form")
	ErrConfigSettingValue       = errors.New("invalid configuration setting value")
	ErrConfigSettingReference   = errors.New("configuration requires an approved file reference")
	ErrConfigSettingCredentials = errors.New("invalid TLS credential files")
)

const (
	ConfigOptionsScope    = "options"
	ConfigViewScope       = "view"
	ConfigACLScope        = "acl"
	ConfigNewViewScope    = "new-view"
	ConfigNewACLScope     = "new-acl"
	ConfigZoneScope       = "zone"
	ConfigLoggingScope    = "logging"
	ConfigStatisticsScope = "statistics-channels"
	ConfigTSIGScope       = "tsig"
	ConfigTLSScope        = "tls"
	ConfigNewTLSScope     = "new-tls"
)

const (
	ConfigChoiceSetting       = "choice"
	ConfigPortSetting         = "port"
	ConfigPathSetting         = "path"
	ConfigAddressSetting      = "addresses"
	ConfigListenerSetting     = "listener"
	ConfigForwarderSetting    = "forwarders"
	ConfigACLSetting          = "acl"
	ConfigViewSetting         = "view"
	ConfigTransferSetting     = "transfer"
	ConfigUpdatePolicySetting = "update-policy"
	ConfigLogChannelSetting   = "log-channel"
	ConfigLogCategorySetting  = "log-category"
	ConfigStatisticSetting    = "statistic"
	ConfigReferenceSetting    = "reference"
	ConfigStringSetting       = "string"
	ConfigListSetting         = "list"
)

type settingScopes uint8

const (
	globalSetting settingScopes = 1 << iota
	viewSetting
	globalAndView = globalSetting | viewSetting
)

type configSettingSpec struct {
	name, group, format string
	scopes              settingScopes
	choices             []string
	repeat, httpOnly    bool
}

var configSettingSpecs = []configSettingSpec{
	{name: "directory", group: "general", format: ConfigPathSetting, scopes: globalSetting},
	{name: "minimal-responses", group: "general", format: ConfigChoiceSetting, scopes: globalAndView, choices: []string{"yes", "no", "no-auth", "no-auth-recursive"}},
	{name: "match-clients", group: "matching", format: ConfigAddressSetting, scopes: viewSetting},
	{name: "match-destinations", group: "matching", format: ConfigAddressSetting, scopes: viewSetting},
	{name: "match-recursive-only", group: "matching", format: ConfigChoiceSetting, scopes: viewSetting, choices: []string{"yes", "no"}},
	{name: "allow-query", group: "access", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "allow-query-on", group: "access", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "allow-proxy", group: "access", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "allow-proxy-on", group: "access", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "recursion", group: "recursion", format: ConfigChoiceSetting, scopes: globalAndView, choices: []string{"yes", "no"}},
	{name: "allow-recursion", group: "recursion", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "allow-recursion-on", group: "recursion", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "allow-query-cache", group: "recursion", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "allow-query-cache-on", group: "recursion", format: ConfigAddressSetting, scopes: globalAndView},
	{name: "dnssec-validation", group: "dnssec", format: ConfigChoiceSetting, scopes: globalAndView, choices: []string{"auto", "yes", "no"}},
	dnssecPolicySpec,
	trustAnchorsSpec,
	{name: responsePolicyDirective, group: "response-policy", format: ConfigResponsePolicySetting, scopes: globalAndView},
	{name: "forward", group: "forwarding", format: ConfigChoiceSetting, scopes: globalAndView, choices: []string{"first", "only"}},
	{name: "forwarders", group: "forwarding", format: ConfigForwarderSetting, scopes: globalAndView},
	{name: "listen-on", group: "listeners", format: ConfigListenerSetting, scopes: globalSetting, repeat: true},
	{name: "listen-on-v6", group: "listeners", format: ConfigListenerSetting, scopes: globalSetting, repeat: true},
	{name: "port", group: "transports", format: ConfigPortSetting, scopes: globalSetting},
	{name: "tls-port", group: "transports", format: ConfigPortSetting, scopes: globalSetting},
	{name: "http-port", group: "transports", format: ConfigPortSetting, scopes: globalSetting, httpOnly: true},
	{name: "https-port", group: "transports", format: ConfigPortSetting, scopes: globalSetting, httpOnly: true},
	allowTransferSpec,
	allowUpdateSpec,
	updateForwardSpec,
}

// ConfigSettings projects the supported controls from one physical snapshot
// of the include graph. The configuration edit permission is required for it.
type ConfigSettings struct {
	Version    string
	Supported  bool
	HTTP       bool
	Statistics bool
	Scopes     []ConfigSettingScope

	scan        *configScan
	secrets     map[string][]configSourceMask
	occurrences map[string]int
	writable    map[string]bool
}

type ConfigSettingScope struct {
	Kind, Name, Class, View string
	Source                  Source
	Settings                []ConfigSetting
}

type ConfigSetting struct {
	Name, Group, Format string
	Label               string
	Choices             []string
	Value               ConfigSettingInput
	Source, Inherited   Source
	Configured          bool
	Editable            bool
	SourceEditor        bool

	statement configStatement
	insertion configPosition
}

// ConfigSettingInput contains the operands of one supported directive.
type ConfigSettingInput struct {
	Value, Name, Class     string
	Port, Proxy, TLS, HTTP string
	Transport              string
	Log                    ConfigLogInput
	Entries                string
	Remove                 bool
}

func (b *Instance) ConfigSettings(ctx context.Context) (*ConfigSettings, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return nil, err
	}
	settings := &ConfigSettings{
		scan: scan, secrets: scan.configSourceSecrets(), occurrences: configSourceOccurrences(scan),
		writable: make(map[string]bool),
	}
	settings.Version, settings.Supported, settings.HTTP, settings.Statistics = b.configSettingsVersion(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for path, file := range scan.files {
		settings.writable[path] = b.checkConfigSource(file) == nil
	}
	main := scan.files[scan.main]
	end := configPosition{file: main, offset: len(main.text)}
	global := ConfigSettingScope{Kind: ConfigOptionsScope, Source: main.source(end.offset, end.offset)}
	globalAt := end
	var globalOptions OptionSet
	for _, stmt := range scan.statements {
		if stmt.keyword == "options" {
			if !plainBlock(stmt) || stmt.arguments() != "" {
				return nil, stmt.problem(syntaxError("expected an options block"))
			}
			global.Source, globalAt = stmt.source(), stmt.close
			globalOptions = collectOptions(stmt.body)
			break
		}
	}
	global.Settings = settings.blockSettings(globalSetting, globalOptions, nil, globalAt)
	settings.Scopes = append(settings.Scopes, global)
	for _, stmt := range scan.statements {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch stmt.keyword {
		case "view":
			name, class, err := blockIdentity(stmt)
			if err != nil {
				return nil, stmt.problem(err)
			}
			if class == "" {
				class = "IN"
			}
			options := collectOptions(stmt.body)
			rows := settings.blockSettings(viewSetting, options, globalOptions, stmt.close)
			rows = append(rows, settings.keySettings(stmt.body, stmt.close)...)
			settings.Scopes = append(settings.Scopes, ConfigSettingScope{
				Kind: ConfigViewScope, Name: name, Class: class, Source: stmt.source(), Settings: rows,
			})
			settings.addZonePolicyScopes(stmt.body, name, class, overlayOptions(globalOptions, options))
		case "acl":
			name, rest, err := nextConfigToken(stmt.arguments())
			if err != nil || !name.isWord() || skipTrivia(rest) != "" || !plainBlock(stmt) {
				return nil, stmt.problem(syntaxError("expected an ACL name and block"))
			}
			row := settings.configuredSetting(configSettingSpec{name: "acl", format: ConfigACLSetting}, stmt)
			settings.Scopes = append(settings.Scopes, ConfigSettingScope{
				Kind: ConfigACLScope, Name: name.value(), Source: stmt.source(), Settings: []ConfigSetting{row},
			})
		}
	}
	settings.addZonePolicyScopes(scan.statements, DefaultView, "IN", globalOptions)
	settings.addServiceSettings(end)
	settings.addDNSSECSettings(end)
	for _, spec := range []configSettingSpec{{name: "acl", format: ConfigACLSetting}, {name: "view", format: ConfigViewSetting}} {
		row := settings.newSetting(spec, end)
		settings.Scopes = append(settings.Scopes, ConfigSettingScope{
			Kind: "new-" + spec.name, Source: row.Source, Settings: []ConfigSetting{row},
		})
	}
	return settings, nil
}

// BIND 9.20 is the first supported stable branch. DNS over HTTP additionally
// requires libnghttp2, which named reports in its build and linkage details.
func (b *Instance) configSettingsVersion(ctx context.Context) (version string, supported, http, stats bool) {
	out, err := b.runner.run(ctx, "/", b.cfg.Tools.Named, "-V")
	if err != nil {
		return "", false, false, false
	}
	first, _, _ := strings.Cut(strings.TrimSpace(out.stdout), "\n")
	match := versionLine.FindStringSubmatch(first)
	if len(match) == 0 {
		return "", false, false, false
	}
	version = match[1]
	minor, err := strconv.Atoi(strings.SplitN(version, ".", 3)[1])
	supported = err == nil && minor >= 20 && minor%2 == 0
	http = supported && (strings.Contains(out.stdout, "\nlinked to libnghttp2 version:") ||
		strings.Contains(out.stdout, "\ncompiled with libnghttp2 version:"))
	stats = supported && (strings.Contains(out.stdout, "linked to libxml2 version:") ||
		strings.Contains(out.stdout, "compiled with libxml2 version:") ||
		strings.Contains(out.stdout, "linked to json-c version:") ||
		strings.Contains(out.stdout, "compiled with json-c version:"))
	return version, supported, http, stats
}

func (s *ConfigSettings) blockSettings(scope settingScopes, options, inherited OptionSet, insert configPosition) []ConfigSetting {
	var rows []ConfigSetting
	for _, spec := range configSettingSpecs {
		if spec.scopes&scope == 0 {
			continue
		}
		rows = append(rows, s.optionSettings(spec, options, inherited, insert)...)
	}
	return rows
}

func (s *ConfigSettings) optionSettings(spec configSettingSpec, options, inherited OptionSet, insert configPosition) []ConfigSetting {
	var rows []ConfigSetting
	configured := options[spec.name]
	if spec.httpOnly && !s.HTTP && len(configured) == 0 {
		return nil
	}
	for _, option := range configured {
		rows = append(rows, s.configuredSetting(spec, option.statement))
	}
	if len(configured) == 0 || spec.repeat {
		row := s.newSetting(spec, insert)
		if global := inherited[spec.name]; len(global) == 1 {
			row.Inherited = global[0].Source
		}
		rows = append(rows, row)
	}
	return rows
}

func (s *ConfigSettings) newSetting(spec configSettingSpec, at configPosition) ConfigSetting {
	return ConfigSetting{
		Name: spec.name, Group: spec.group, Format: spec.format, Choices: spec.choices,
		Source: at.file.source(at.offset, at.offset), insertion: at,
		Editable:     s.settingsAvailable(spec) && s.writable[at.file.path] && s.occurrences[at.file.path] <= 1,
		SourceEditor: s.writable[at.file.path],
	}
}

func (s *ConfigSettings) configuredSetting(spec configSettingSpec, stmt configStatement) ConfigSetting {
	source := stmt.source()
	row := ConfigSetting{
		Name: spec.name, Group: spec.group, Format: spec.format, Choices: spec.choices,
		Configured: true, Source: source, statement: stmt, SourceEditor: s.writable[source.File],
	}
	if !stmt.hasFileRange() || s.occurrences[source.File] > 1 || s.hasSettingInclude(stmt) {
		return row
	}
	if slices.ContainsFunc(s.secrets[source.File], func(mask configSourceMask) bool {
		return mask.start < source.End && mask.end > source.Offset
	}) {
		return row
	}
	value, ok := readConfigSetting(spec, stmt, s.HTTP)
	if ok {
		row.Value = value
		row.Editable = s.settingsAvailable(spec) && s.writable[source.File]
	}
	return row
}

func (s *ConfigSettings) settingsAvailable(spec configSettingSpec) bool {
	return s.Supported && (!spec.httpOnly || s.HTTP) && (spec.format != ConfigStatisticSetting || s.Statistics)
}

func (s *ConfigSettings) hasSettingInclude(stmt configStatement) bool {
	return slices.ContainsFunc(s.scan.includes, func(in Include) bool {
		return in.Parent == stmt.start.include && in.Source.Offset > stmt.start.offset && in.Source.Offset < stmt.end.offset
	})
}

func (s *ConfigSettings) Setting(scope, index int) (ConfigSetting, bool) {
	if scope < 0 || scope >= len(s.Scopes) || index < 0 || index >= len(s.Scopes[scope].Settings) {
		return ConfigSetting{}, false
	}
	return s.Scopes[scope].Settings[index], true
}

func (s *ConfigSettings) ReadSource(scope, index int) (*ConfigSource, error) {
	setting, ok := s.Setting(scope, index)
	if !ok || !setting.Editable {
		return nil, ErrConfigSettingTarget
	}
	return s.scan.instance.readConfigSource(s.scan, setting.Source.File, s.secrets)
}
