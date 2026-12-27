package bind

import (
	"net/netip"
	"strconv"
	"strings"
)

// statisticChannel reads an inet address, optional port and optional ACL.
func readStatisticChannel(stmt configStatement) (ConfigSettingInput, bool) {
	var input ConfigSettingInput
	tokens, err := configSettingTokens(stmt.arguments())
	if err != nil || len(tokens) == 0 || tokens[0].kind != 'w' {
		return input, false
	}
	input.Value = tokens[0].raw
	tokens = tokens[1:]
	if len(tokens) >= 2 && strings.EqualFold(tokens[0].raw, "port") && tokens[1].kind == 'w' {
		input.Port = tokens[1].raw
		tokens = tokens[2:]
	}
	if stmt.hasBlock() {
		if !plainBlock(stmt) || len(tokens) != 1 || !strings.EqualFold(tokens[0].raw, "allow") {
			return input, false
		}
		input.Entries, err = configSettingList(optionBody(stmt), true)
		if err != nil {
			return input, false
		}
		if input.Entries == "" {
			input.Entries = "none;"
		}
	} else if len(tokens) != 0 {
		return input, false
	}
	_, err = statisticChannelText(input)
	return input, err == nil
}

func statisticChannelText(input ConfigSettingInput) (string, error) {
	if input.Value != "*" {
		addr, err := netip.ParseAddr(input.Value)
		if err != nil || addr.Zone() != "" {
			return "", ErrConfigSettingValue
		}
	}
	text := "inet " + input.Value
	if input.Port != "" {
		port, err := strconv.ParseUint(input.Port, 10, 16)
		if err != nil || port == 0 {
			return "", ErrConfigSettingValue
		}
		text += " port " + input.Port
	}
	entries, err := configSettingList(input.Entries, true)
	if err != nil {
		return "", err
	}
	if entries != "" {
		text += " allow { " + entries + " }"
	}
	return text + ";", nil
}

func optionBody(stmt configStatement) string {
	if stmt.hasBlock() && stmt.open.include == stmt.close.include {
		return stmt.open.file.text[stmt.open.offset+1 : stmt.close.offset]
	}
	return ""
}
