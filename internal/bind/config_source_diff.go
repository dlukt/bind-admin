package bind

import (
	"strings"

	"github.com/sergi/go-diff/diffmatchpatch"
)

var configSourceNewlines = strings.NewReplacer("\r\n", "\n", "\r", "\n")

func configNormalizeLines(text string) string { return configSourceNewlines.Replace(text) }

func configLineEndings(text string) []string {
	var endings []string
	for offset := 0; offset < len(text); {
		next := strings.IndexAny(text[offset:], "\r\n")
		if next < 0 {
			break
		}
		offset += next
		size := 1
		if strings.HasPrefix(text[offset:], "\r\n") {
			size = 2
		}
		endings = append(endings, text[offset:offset+size])
		offset += size
	}
	return endings
}

// Textareas normalize newlines. Keep the line ending of unchanged text even
// in a mixed file, and use the first original line ending for new lines.
func restoreConfigLineEndings(base, submitted string) string {
	text := configNormalizeLines(submitted)
	if !strings.ContainsRune(base, '\r') {
		return text
	}
	endings := configLineEndings(base)
	ending := endings[0]
	differ := diffmatchpatch.New()
	var out strings.Builder
	line := 0
	for _, diff := range differ.DiffMain(configNormalizeLines(base), text, true) {
		switch diff.Type {
		case diffmatchpatch.DiffDelete:
			line += strings.Count(diff.Text, "\n")
		case diffmatchpatch.DiffInsert:
			out.WriteString(strings.ReplaceAll(diff.Text, "\n", ending))
		case diffmatchpatch.DiffEqual:
			rest := diff.Text
			for {
				before, after, found := strings.Cut(rest, "\n")
				out.WriteString(before)
				if !found {
					break
				}
				out.WriteString(endings[line])
				line++
				rest = after
			}
		}
	}
	return out.String()
}

// The diff runs on text that has already been redacted on both sides.
func configSourceDiff(path, before, after string) DraftDiff {
	file := draftFile{before: before, after: after, config: true}
	differ := diffmatchpatch.New()
	offset := 0
	for _, diff := range differ.DiffMain(before, after, true) {
		switch diff.Type {
		case diffmatchpatch.DiffEqual:
			offset += len(diff.Text)
		case diffmatchpatch.DiffDelete:
			end := offset + len(diff.Text)
			file.replacements = append(file.replacements, masterReplacement{textSpan: textSpan{offset, end}})
			offset = end
		case diffmatchpatch.DiffInsert:
			file.replacements = append(file.replacements, masterReplacement{textSpan: textSpan{offset, offset}, text: diff.Text})
		}
	}
	return file.diffVisible(path, draftPreviewLimit, []textSpan{{0, len(before)}}, []textSpan{{0, len(after)}})
}
