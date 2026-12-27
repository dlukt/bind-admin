package bind

import (
	"slices"
	"strings"
	"unicode/utf8"
)

const ConfigResponsePolicySetting = responsePolicyDirective

var responsePolicyZoneModifiers = []string{
	"add-soa", "log", "max-policy-ttl", "min-update-interval", "policy",
	"recursive-only", "nsip-enable", "nsdname-enable", "ede",
}

var responsePolicyModifiers = []string{
	"add-soa", "break-dnssec", "max-policy-ttl", "min-update-interval", "min-ns-dots",
	"nsip-wait-recurse", "nsdname-wait-recurse", "qname-wait-recurse", "recursive-only",
	"servfail-until-ready", "nsip-enable", "nsdname-enable",
}

func readResponsePolicySetting(stmt configStatement) (ConfigSettingInput, bool) {
	if !stmt.hasBlock() || stmt.arguments() != "" {
		return ConfigSettingInput{}, false
	}
	body := stmt.open.file.text[stmt.open.offset+1 : stmt.close.offset]
	entries, modifiers, err := responsePolicyParts(ConfigSettingInput{Entries: body, Value: stmt.trailing})
	return ConfigSettingInput{Entries: entries, Value: modifiers}, err == nil
}

func responsePolicyText(input ConfigSettingInput) (string, error) {
	entries, modifiers, err := responsePolicyParts(input)
	if err != nil {
		return "", err
	}
	text := responsePolicyDirective + " { " + entries + " }"
	if modifiers != "" {
		text += " " + modifiers
	}
	return text + ";", nil
}

func responsePolicyParts(input ConfigSettingInput) (entries, modifiers string, err error) {
	entries, err = configSettingList(input.Entries, false)
	if err != nil {
		return "", "", err
	}
	for entry := range strings.SplitSeq(entries, "\n") {
		if entry == "" {
			continue
		}
		tokens, err := configSettingTokens(entry)
		if err != nil || len(tokens) < 3 || !strings.EqualFold(tokens[0].raw, "zone") ||
			tokens[0].kind != 'w' || !tokens[1].isWord() {
			return "", "", ErrConfigSettingValue
		}
		if _, err := canonicalZoneName(tokens[1].value()); err != nil || !validResponsePolicyModifiers(tokens[2:len(tokens)-1], true) {
			return "", "", ErrConfigSettingValue
		}
	}
	if len(input.Value) > ConfigSettingValueLimit || !utf8.ValidString(input.Value) || strings.ContainsRune(input.Value, 0) {
		return "", "", ErrConfigSettingValue
	}
	tokens, err := configSettingTokens(input.Value)
	if err != nil || !validResponsePolicyModifiers(tokens, false) {
		return "", "", ErrConfigSettingValue
	}
	var parts []string
	for _, token := range tokens {
		parts = append(parts, token.raw)
	}
	return entries, strings.Join(parts, " "), nil
}

func validResponsePolicyModifiers(tokens []configToken, perZone bool) bool {
	allowed := responsePolicyModifiers
	if perZone {
		allowed = responsePolicyZoneModifiers
	}
	for len(tokens) > 0 {
		key := strings.ToLower(tokens[0].raw)
		if len(tokens) < 2 || tokens[0].kind != 'w' || !slices.Contains(allowed, key) || !tokens[1].isWord() {
			return false
		}
		if key == "policy" && strings.EqualFold(tokens[1].value(), "cname") {
			if len(tokens) < 3 || !tokens[2].isWord() {
				return false
			}
			tokens = tokens[3:]
		} else {
			tokens = tokens[2:]
		}
	}
	return true
}
