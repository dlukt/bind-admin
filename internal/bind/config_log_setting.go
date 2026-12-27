package bind

import (
	"strconv"
	"strings"
)

// ConfigLogInput covers the destination and severity of a logging channel.
type ConfigLogInput struct {
	Destination, File, Facility, Rotation, Severity string
}

func readLogChannel(stmt configStatement) (ConfigSettingInput, bool) {
	var input ConfigSettingInput
	if _, ok := configBlockName(stmt); !ok {
		return input, false
	}
	for _, child := range stmt.body {
		if isLogDestination(child.keyword) {
			if input.Log.Destination != "" || !readLogDestination(child, &input.Log) {
				return input, false
			}
		}
		if child.keyword == "severity" {
			tokens, err := configSettingTokens(child.arguments())
			if child.hasBlock() || err != nil || input.Log.Severity != "" {
				return input, false
			}
			input.Log.Severity, err = logWords(tokens)
			if err != nil || input.Log.Severity == "" {
				return input, false
			}
		}
	}
	_, _, err := input.Log.statements()
	return input, err == nil
}

func isLogDestination(name string) bool {
	switch name {
	case "file", "syslog", "null", "stderr":
		return true
	default:
		return false
	}
}

func readLogDestination(stmt configStatement, log *ConfigLogInput) bool {
	if stmt.hasBlock() {
		return false
	}
	tokens, err := configSettingTokens(stmt.arguments())
	if err != nil {
		return false
	}
	log.Destination = stmt.keyword
	switch stmt.keyword {
	case "file":
		if len(tokens) == 0 || tokens[0].kind != '"' {
			return false
		}
		log.File = tokens[0].value()
		log.Rotation, err = logWords(tokens[1:])
		return err == nil
	case "syslog":
		log.Facility, err = logWords(tokens)
		return err == nil && len(tokens) <= 1
	default:
		return len(tokens) == 0
	}
}

func logWords(tokens []configToken) (string, error) {
	words := make([]string, len(tokens))
	for i, token := range tokens {
		if !token.isWord() {
			return "", ErrConfigSettingValue
		}
		words[i] = token.value()
	}
	return strings.Join(words, " "), nil
}

func logOperand(value string) bool {
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || char == '-' || char == '_') {
			return false
		}
	}
	return value != ""
}

func (log ConfigLogInput) statements() (destination, severity string, err error) {
	if !isLogDestination(log.Destination) {
		return "", "", ErrConfigSettingValue
	}
	destination = log.Destination
	switch log.Destination {
	case "file":
		name, err := quotedConfigSetting(log.File)
		if err != nil {
			return "", "", err
		}
		destination += " " + name
		for _, field := range strings.Fields(log.Rotation) {
			if !logOperand(field) {
				return "", "", ErrConfigSettingValue
			}
			destination += " " + field
		}
	case "syslog":
		if log.Facility != "" {
			if !logOperand(log.Facility) {
				return "", "", ErrConfigSettingValue
			}
			destination += " " + log.Facility
		}
	}
	if fields := strings.Fields(log.Severity); len(fields) != 0 {
		if len(fields) > 2 || !logOperand(fields[0]) {
			return "", "", ErrConfigSettingValue
		}
		if len(fields) == 2 {
			if _, err := strconv.ParseUint(fields[1], 10, 32); fields[0] != "debug" || err != nil {
				return "", "", ErrConfigSettingValue
			}
		}
		severity = "severity " + strings.Join(fields, " ") + ";"
	}
	return destination + ";", severity, nil
}

func (row ConfigSetting) logChannelText(input ConfigSettingInput) (string, error) {
	name, err := row.namedSettingOperand(input.Name)
	if err != nil {
		return "", err
	}
	destination, severity, err := input.Log.statements()
	if err != nil {
		return "", err
	}
	body := destination
	if severity != "" {
		body += " " + severity
	}
	return "channel " + name + " { " + body + " };", nil
}

// Edit the owned child statements in place so every other channel option
// keeps its original spelling, comments and order.
func (row ConfigSetting) logChannelChanges(before string, log ConfigLogInput) ([]configSettingChange, error) {
	dest, severity, err := log.statements()
	if err != nil {
		return nil, err
	}
	current := row.Value.Log
	oldDest, oldSeverity, err := current.statements()
	if err != nil {
		return nil, err
	}
	var edits []configSettingChange
	for _, child := range row.statement.body {
		var replacement string
		switch {
		case isLogDestination(child.keyword) && dest != oldDest:
			replacement = dest
		case child.keyword == "severity" && severity != oldSeverity:
			replacement = severity
		default:
			continue
		}
		changes, err := configSettingChanges(before, child.start.offset, child.end.offset, replacement)
		if err != nil {
			return nil, err
		}
		edits = append(edits, changes...)
	}
	if severity != "" && oldSeverity == "" {
		edits = append(edits, settingInsertion(before, row.statement.close.offset, "", severity))
	}
	return edits, nil
}
