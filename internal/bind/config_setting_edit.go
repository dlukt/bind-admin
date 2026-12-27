package bind

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/sergi/go-diff/diffmatchpatch"
)

type configSettingChange struct {
	textSpan
	text string
}

// ProposeDraft constructs the exact source edit selected by this snapshot.
// The source editor's candidate, validation and activation paths are shared.
func (s *ConfigSettings) ProposeDraft(ctx context.Context, source *ConfigSource, scope, index int, input ConfigSettingInput) (*Draft, error) {
	row, ok := s.Setting(scope, index)
	if !ok || !row.Editable || source == nil || source.scan != s.scan || source.Path != row.Source.File {
		return nil, ErrConfigSettingTarget
	}
	if row.Name == "algorithm" && row.Configured && input.Remove {
		return nil, ErrConfigSettingValue
	}
	var attached *configIncludeReference
	if row.Format == ConfigReferenceSetting {
		var err error
		attached, err = s.scan.instance.settingIncludeReference(row.Name, input.Value)
		if err != nil {
			return nil, err
		}
	}
	text, err := row.text(input, s.HTTP)
	if err != nil {
		return nil, err
	}
	input.Entries = normalizeSourceNewlines(input.Entries)
	before := source.projection.original
	var edits []configSettingChange
	switch {
	case row.Configured && !input.Remove && input == row.Value:
		// Keep the spelling of equivalent booleans and quoted operands.
	case row.Configured && row.Format == ConfigLogChannelSetting && !input.Remove:
		edits, err = row.logChannelChanges(before, input.Log)
		if err != nil {
			return nil, err
		}
	case row.Configured:
		start := row.Source.Offset
		if row.Format == ConfigACLSetting && !input.Remove {
			// The ACL name is its identity. Replace only the body.
			start = row.statement.open.offset
			text = strings.TrimPrefix(text, "acl ")
		}
		edits, err = configSettingChanges(before, start, row.Source.End, text)
		if err != nil {
			return nil, err
		}
	default:
		kind := s.Scopes[scope].Kind
		edits = []configSettingChange{settingInsertion(before, row.insertion.offset, kind, text)}
	}
	after, masks, err := editConfigSettingSource(source.projection, edits)
	if err != nil {
		return nil, err
	}
	return s.scan.instance.proposeConfigDraft(ctx, source, after, masks, attached)
}

func settingInsertion(before string, offset int, kind, setting string) configSettingChange {
	newline := "\n"
	if first, _, found := strings.Cut(before, "\n"); found && strings.HasSuffix(first, "\r") {
		newline = "\r\n"
	}
	if offset == len(before) {
		switch kind {
		case ConfigOptionsScope, ConfigLoggingScope, ConfigStatisticsScope:
			setting = kind + " {\n\t" + setting + "\n};"
		}
		setting = strings.ReplaceAll(setting, "\n", newline) + newline
		if offset > 0 && before[offset-1] != '\n' {
			setting = newline + setting
		}
		return configSettingChange{textSpan{offset, offset}, setting}
	}
	lineStart := strings.LastIndexByte(before[:offset], '\n') + 1
	prefix := before[lineStart:offset]
	if strings.Trim(prefix, " \t") == "" {
		indent := prefix + "\t"
		setting = indent + strings.ReplaceAll(setting, "\n", newline+indent) + newline
		return configSettingChange{textSpan{lineStart, lineStart}, setting}
	}
	setting = newline + "\t" + strings.ReplaceAll(setting, "\n", newline+"\t") + newline
	return configSettingChange{textSpan{offset, offset}, setting}
}

func configSettingTokens(text string) ([]configToken, error) {
	var tokens []configToken
	for offset := 0; offset < len(text); {
		token, rest, err := nextConfigToken(text[offset:])
		if err != nil {
			return nil, err
		}
		if token.kind == 0 {
			break
		}
		token.offset += offset
		tokens = append(tokens, token)
		offset = len(text) - len(rest)
	}
	return tokens, nil
}

// Keep the original text around unchanged tokens. A changed range can cross
// comments, which are kept in place by splitting edits at non-space trivia.
func configSettingChanges(before string, start, end int, replacement string) ([]configSettingChange, error) {
	original := before[start:end]
	old, err := configSettingTokens(original)
	if err != nil {
		return nil, err
	}
	next, err := configSettingTokens(replacement)
	if err != nil {
		return nil, err
	}
	var edits []configSettingChange
	var first, last, nextFirst, nextLast int
	for _, diff := range diffSettingTokens(old, next) {
		size := utf8.RuneCountInString(diff.Text)
		switch diff.Type {
		case diffmatchpatch.DiffEqual:
			edits = appendSettingChanges(edits, original, replacement, start, old, next, first, last, nextFirst, nextLast)
			last, nextLast = last+size, nextLast+size
			first, nextFirst = last, nextLast
		case diffmatchpatch.DiffDelete:
			last += size
		case diffmatchpatch.DiffInsert:
			nextLast += size
		}
	}
	return appendSettingChanges(edits, original, replacement, start, old, next, first, last, nextFirst, nextLast), nil
}

func diffSettingTokens(old, next []configToken) []diffmatchpatch.Diff {
	ids := make(map[string]rune)
	encode := func(tokens []configToken) []rune {
		out := make([]rune, 0, len(tokens))
		for i, token := range tokens {
			key := token.raw
			if i == 0 && token.kind == 'w' {
				key = strings.ToLower(key)
			}
			id, ok := ids[key]
			if !ok {
				// Use whole Unicode code points. Sources are bounded to 256 KiB.
				id = 0xe000 + rune(len(ids))
				ids[key] = id
			}
			out = append(out, id)
		}
		return out
	}
	return diffmatchpatch.New().DiffMainRunes(encode(old), encode(next), false)
}

func appendSettingChanges(edits []configSettingChange, original, replacement string, start int,
	old, next []configToken, first, last, nextFirst, nextLast int,
) []configSettingChange {
	if first == last && nextFirst == nextLast {
		return edits
	}
	var text string
	if nextFirst < nextLast {
		text = replacement[next[nextFirst].offset:settingTokenEnd(next[nextLast-1])]
		if strings.Contains(original, "\r\n") {
			text = strings.ReplaceAll(text, "\n", "\r\n")
		}
	}
	if first == last {
		// Insert after the unchanged prefix, leaving any intervening comment
		// with the following token.
		at := start
		if first > 0 {
			at += settingTokenEnd(old[first-1])
			if next[nextFirst].kind != ';' {
				text = " " + text
			}
		}
		if first < len(old) && at == start+old[first].offset && next[nextLast-1].isWord() && old[first].isWord() {
			text += " "
		}
		return append(edits, configSettingChange{textSpan{at, at}, text})
	}
	if text != "" && last < len(old) && settingTokenEnd(old[last-1]) == old[last].offset &&
		next[nextLast-1].isWord() && old[last].isWord() {
		text += " "
	}
	if text != "" && first > 0 && settingTokenEnd(old[first-1]) == old[first].offset &&
		old[first-1].isWord() && next[nextFirst].isWord() {
		text = " " + text
	}
	group := first
	for i := first + 1; i <= last; i++ {
		edge := settingTokenEnd(old[i-1])
		if i == last || strings.TrimSpace(original[edge:old[i].offset]) != "" {
			edits = append(edits, configSettingChange{textSpan{start + old[group].offset, start + edge}, text})
			group, text = i, ""
		}
	}
	return edits
}

func settingTokenEnd(token configToken) int { return token.offset + len(token.raw) }

func editConfigSettingSource(source configSourceProjection, edits []configSettingChange) (string, []configSourceMask, error) {
	var out strings.Builder
	offset := 0
	for _, edit := range edits {
		out.WriteString(source.original[offset:edit.start])
		out.WriteString(edit.text)
		offset = edit.end
	}
	out.WriteString(source.original[offset:])
	masks := make([]configSourceMask, 0, len(source.masks))
	next, delta := 0, 0
	for _, mask := range source.masks {
		for next < len(edits) && edits[next].end <= mask.start {
			edit := edits[next]
			delta += len(edit.text) - (edit.end - edit.start)
			next++
		}
		if next < len(edits) && edits[next].start < mask.end {
			return "", nil, ErrConfigSourceMasked
		}
		mask.start += delta
		mask.end += delta
		masks = append(masks, mask)
	}
	return out.String(), masks, nil
}
