package bind

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const ConfigSettingEntryLimit = 64 << 10
const ConfigSettingValueLimit = 4096

func readConfigSetting(spec configSettingSpec, stmt configStatement, http bool) (ConfigSettingInput, bool) {
	var input ConfigSettingInput
	switch spec.format {
	case ConfigResponsePolicySetting:
		return readResponsePolicySetting(stmt)
	case ConfigChoiceSetting, ConfigPortSetting, ConfigPathSetting:
		var err error
		input.Value, err = stmt.word()
		if err != nil {
			return input, false
		}
		if spec.format == ConfigChoiceSetting {
			input.Value = strings.ToLower(input.Value)
			if slices.Contains(spec.choices, "yes") {
				switch input.Value {
				case "true", "1":
					input.Value = "yes"
				case "false", "0":
					input.Value = "no"
				}
			}
		}
	default:
		if !plainBlock(stmt) {
			return input, false
		}
		if spec.format == ConfigListenerSetting || spec.format == ConfigForwarderSetting {
			if !readSettingModifiers(spec.format, stmt.arguments(), &input) {
				return input, false
			}
		} else if spec.format != ConfigACLSetting && stmt.arguments() != "" {
			return input, false
		}
		body := stmt.open.file.text[stmt.open.offset+1 : stmt.close.offset]
		var err error
		input.Entries, err = configSettingList(body, spec.format != ConfigForwarderSetting)
		if err != nil {
			return input, false
		}
	}
	setting := ConfigSetting{Name: spec.name, Format: spec.format, Choices: spec.choices, Configured: true}
	_, err := setting.text(input, http)
	return input, err == nil
}

func readSettingModifiers(format, args string, input *ConfigSettingInput) bool {
	for skipTrivia(args) != "" {
		key, tail, err := nextConfigToken(args)
		if err != nil || key.kind != 'w' {
			return false
		}
		value, tail, err := nextConfigToken(tail)
		if err != nil || !value.isWord() || value.value() == "" {
			return false
		}
		var field *string
		switch strings.ToLower(key.raw) {
		case "port":
			field = &input.Port
		case "tls":
			field = &input.TLS
		case "proxy":
			if format == ConfigListenerSetting {
				field = &input.Proxy
			}
		case "http":
			if format == ConfigListenerSetting {
				field = &input.HTTP
			}
		}
		if field == nil || *field != "" {
			return false
		}
		*field, args = value.value(), tail
	}
	return true
}

// Parse just the form's list boundary. The installed BIND checker validates
// address-match elements, forwarder endpoints and references in the candidate.
func configSettingList(text string, nested bool) (string, error) {
	if len(text) > ConfigSettingEntryLimit || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return "", ErrConfigSettingValue
	}
	tokens, err := configSettingTokens(text)
	if err != nil {
		return "", ErrConfigSettingValue
	}
	var out strings.Builder
	depth := 0
	for i, token := range tokens {
		switch token.kind {
		case '{':
			if !nested || depth == maxBlockDepth {
				return "", ErrConfigSettingValue
			}
			depth++
		case '}':
			if depth == 0 {
				return "", ErrConfigSettingValue
			}
			depth--
		case 'w':
			if strings.EqualFold(token.raw, "include") && i+1 < len(tokens) && tokens[i+1].kind == '"' {
				return "", ErrConfigSettingValue
			}
		}
		if out.Len() != 0 && token.kind != ';' && !(tokens[i-1].kind == ';' && depth == 0) {
			out.WriteByte(' ')
		}
		out.WriteString(token.raw)
		if token.kind == ';' && depth == 0 && i < len(tokens)-1 {
			out.WriteByte('\n')
		}
	}
	if depth != 0 || (len(tokens) > 0 && tokens[len(tokens)-1].kind != ';') {
		return "", ErrConfigSettingValue
	}
	return out.String(), nil
}

func (row ConfigSetting) text(input ConfigSettingInput, http bool) (string, error) {
	if input.Remove {
		if row.Configured {
			return "", nil
		}
		return "", ErrConfigSettingValue
	}
	var head string
	switch row.Format {
	case ConfigResponsePolicySetting:
		return responsePolicyText(input)
	case ConfigChoiceSetting:
		if !slices.Contains(row.Choices, input.Value) {
			return "", ErrConfigSettingValue
		}
		head = input.Value
	case ConfigPortSetting:
		if !validConfigSettingPort(input.Value) {
			return "", ErrConfigSettingValue
		}
		head = input.Value
	case ConfigPathSetting:
		token, err := quotedConfigSetting(input.Value)
		if err != nil {
			return "", err
		}
		head = token
	case ConfigACLSetting, ConfigViewSetting:
		if !row.Configured {
			name, err := quotedConfigSetting(input.Name)
			if err != nil {
				return "", err
			}
			head = name
		}
	case ConfigListenerSetting, ConfigForwarderSetting:
		value, err := row.settingModifiers(input, http)
		if err != nil {
			return "", err
		}
		head = value
	}
	switch row.Format {
	case ConfigChoiceSetting, ConfigPortSetting, ConfigPathSetting:
		return row.Name + " " + head + ";", nil
	case ConfigViewSetting:
		if !slices.Contains([]string{"IN", "CH", "HS"}, input.Class) {
			return "", ErrConfigSettingValue
		}
		head += " " + input.Class
	}
	entries, err := configSettingList(input.Entries, row.Format != ConfigForwarderSetting)
	if err != nil {
		return "", err
	}
	if row.Format == ConfigViewSetting {
		entries = "match-clients { " + entries + " };"
	}
	return strings.TrimSpace(row.Name+" "+head) + " { " + entries + " };", nil
}

func validConfigSettingPort(value string) bool {
	_, err := strconv.ParseUint(value, 10, 16)
	return err == nil
}

func quotedConfigSetting(value string) (string, error) {
	if len(value) > ConfigSettingValueLimit || !utf8.ValidString(value) || !validPath(value) {
		return "", ErrConfigSettingValue
	}
	quoted := quote + strings.ReplaceAll(value, quote, escapedQuote) + quote
	token, rest, err := nextConfigToken(quoted)
	if err != nil || rest != "" || token.value() != value {
		return "", ErrConfigSettingValue
	}
	return quoted, nil
}

func (row ConfigSetting) settingModifiers(input ConfigSettingInput, http bool) (string, error) {
	format := row.Format
	// Keep the spelling of an existing profile when editing other fields.
	profile := func(key, value string) (string, error) {
		for rest := row.statement.arguments(); skipTrivia(rest) != ""; {
			keyword, tail, err := nextConfigToken(rest)
			if err != nil {
				break
			}
			token, tail, err := nextConfigToken(tail)
			if err != nil || !token.isWord() {
				break
			}
			if strings.EqualFold(keyword.raw, key) && token.value() == value {
				return token.raw, nil
			}
			rest = tail
		}
		return quotedConfigSetting(value)
	}
	var head []string
	if input.Port != "" {
		if !validConfigSettingPort(input.Port) {
			return "", ErrConfigSettingValue
		}
		head = append(head, "port", input.Port)
	}
	if input.Proxy != "" {
		if format != ConfigListenerSetting || (input.Proxy != "plain" && input.Proxy != "encrypted") {
			return "", ErrConfigSettingValue
		}
		head = append(head, "proxy", input.Proxy)
	}
	if input.TLS != "" {
		token, err := profile("tls", input.TLS)
		if err != nil {
			return "", err
		}
		head = append(head, "tls", token)
	}
	if input.HTTP != "" {
		if format != ConfigListenerSetting || !http {
			return "", ErrConfigSettingValue
		}
		token, err := profile("http", input.HTTP)
		if err != nil {
			return "", err
		}
		head = append(head, "http", token)
	}
	return strings.Join(head, " "), nil
}
