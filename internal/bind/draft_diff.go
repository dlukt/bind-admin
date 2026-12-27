package bind

import (
	"fmt"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

const (
	draftPreviewLimit = 256 << 10
	draftLineLimit    = 4 << 10
	draftMasked       = "[redacted]"
)

// DraftDiff contains only displayable text. Redacted changes can have the
// same visible text on both sides of a hunk.
type DraftDiff struct {
	Path      string
	Text      string
	Truncated bool
}

type draftHunk struct {
	before textSpan
	after  textSpan
}

func (f *draftFile) diff(path string, remaining int) DraftDiff {
	var before, after []textSpan
	if f.config {
		before, after = f.visibleConfig()
	} else {
		before, after = visibleMaster(f.before), visibleMaster(f.after)
	}
	return f.diffVisible(path, remaining, before, after)
}

func (f *draftFile) diffVisible(path string, remaining int, before, after []textSpan) DraftDiff {
	diff := DraftDiff{Path: path}
	if remaining == 0 {
		diff.Truncated = true
		return diff
	}
	var out strings.Builder
	oldOffset, newOffset, oldLine, newLine := 0, 0, 1, 1
	for _, hunk := range f.hunks() {
		oldLine += strings.Count(f.before[oldOffset:hunk.before.start], "\n")
		newLine += strings.Count(f.after[newOffset:hunk.after.start], "\n")
		oldText := f.before[hunk.before.start:hunk.before.end]
		newText := f.after[hunk.after.start:hunk.after.end]
		header := fmt.Sprintf("@@ -%s +%s @@\n", diffRange(oldLine, oldText), diffRange(newLine, newText))
		if len(header) > remaining-out.Len() {
			diff.Truncated = true
			break
		}
		out.WriteString(header)
		if !diff.writeLines(&out, remaining, '-', oldText, hunk.before.start, before, !f.config) ||
			!diff.writeLines(&out, remaining, '+', newText, hunk.after.start, after, !f.config) {
			diff.Truncated = true
			break
		}
		oldLine += strings.Count(oldText, "\n")
		newLine += strings.Count(newText, "\n")
		oldOffset, newOffset = hunk.before.end, hunk.after.end
	}
	diff.Text = out.String()
	return diff
}

// hunks expand exact replacements to whole lines on both sides. Adjacent
// replacements share a hunk so a modified line appears only once.
func (f *draftFile) hunks() []draftHunk {
	var hunks []draftHunk
	delta := 0
	for _, edit := range f.replacements {
		before := edit.textSpan
		after := textSpan{before.start + delta, before.start + delta + len(edit.text)}
		delta += len(edit.text) - (before.end - before.start)
		before.start = lineStart(f.before, before.start)
		after.start = lineStart(f.after, after.start)
		if !lineEnd(f.before, before.end) || !lineEnd(f.after, after.end) {
			before.end = nextLine(f.before, before.end)
			after.end = nextLine(f.after, after.end)
		}
		if n := len(hunks); n != 0 {
			previous := &hunks[n-1]
			if before.start <= previous.before.end || after.start <= previous.after.end {
				previous.before.end = max(previous.before.end, before.end)
				previous.after.end = max(previous.after.end, after.end)
				continue
			}
		}
		hunks = append(hunks, draftHunk{before: before, after: after})
	}
	return hunks
}

func lineStart(text string, offset int) int {
	return strings.LastIndexByte(text[:offset], '\n') + 1
}

func lineEnd(text string, offset int) bool {
	return offset == 0 || offset == len(text) || text[offset-1] == '\n'
}

func nextLine(text string, offset int) int {
	if end := strings.IndexByte(text[offset:], '\n'); end >= 0 {
		return offset + end + 1
	}
	return len(text)
}

func diffRange(line int, text string) string {
	if text == "" {
		return fmt.Sprintf("%d,0", line-1)
	}
	return fmt.Sprintf("%d,%d", line, strings.Count(strings.TrimSuffix(text, "\n"), "\n")+1)
}

func (d *DraftDiff) writeLines(out *strings.Builder, limit int, prefix byte, text string, offset int, spans []textSpan, master bool) bool {
	for text != "" {
		line, rest, newline := strings.Cut(text, "\n")
		line = strings.TrimSuffix(line, "\r")
		var visible string
		if len(line) > draftLineLimit {
			visible, d.Truncated = draftMasked, true
		} else {
			visible = visibleLine(line, offset, spans, master)
		}
		const noNewline = "\\ No newline at end of file\n"
		needed := 2 + len(visible)
		if !newline {
			needed += len(noNewline)
		}
		if needed > limit-out.Len() {
			return false
		}
		out.WriteByte(prefix)
		out.WriteString(visible)
		out.WriteByte('\n')
		if !newline {
			out.WriteString(noNewline)
		}
		offset += len(text) - len(rest)
		text = rest
	}
	return true
}

func visibleLine(line string, offset int, spans []textSpan, master bool) string {
	var out strings.Builder
	at := 0
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end > offset })
	for _, span := range spans[i:] {
		if span.start >= offset+len(line) {
			break
		}
		start := max(span.start-offset, 0)
		end := min(span.end-offset, len(line))
		writeMaskedGap(&out, line[at:start], master)
		out.WriteString(line[start:end])
		at = end
	}
	writeMaskedGap(&out, line[at:], master)
	return out.String()
}

func writeMaskedGap(out *strings.Builder, gap string, master bool) {
	space := " \t"
	if master {
		space += "()"
	}
	if strings.Trim(gap, space) == "" {
		out.WriteString(gap)
		return
	}
	leading := len(gap) - len(strings.TrimLeft(gap, space))
	trailing := len(gap) - len(strings.TrimRight(gap, space))
	out.WriteString(gap[:leading])
	out.WriteString(draftMasked)
	out.WriteString(gap[len(gap)-trailing:])
}

// Configuration edits can add only declarations generated by primaryDeclaration.
// For an existing declaration, expose its zone heading and mask its body and
// surrounding text. This also covers comments and future private directives.
func (f *draftFile) visibleConfig() (before, after []textSpan) {
	delta := 0
	for _, edit := range f.replacements {
		if edit.start != edit.end {
			before = append(before, visibleZoneHead(f.before[edit.start:edit.end], edit.start)...)
		}
		if edit.text != "" {
			start := edit.start + delta
			after = append(after, textSpan{start, start + len(edit.text)})
		}
		delta += len(edit.text) - (edit.end - edit.start)
	}
	return before, after
}

func visibleZoneHead(text string, offset int) []textSpan {
	var spans []textSpan
	for range 4 { // zone, quoted name, optional class, opening brace
		token, rest, err := nextConfigToken(text)
		if err != nil || len(token.raw) == 0 {
			return nil
		}
		start := offset + token.offset
		spans = append(spans, textSpan{start, start + len(token.raw)})
		if token.kind == '{' {
			return spans
		}
		offset += len(text) - len(rest)
		text = rest
	}
	return nil
}

// Show record identity and ordinary address, name and numeric data. Free-form
// RDATA, comments, include arguments and other source text may carry secrets.
func visibleMaster(text string) []textSpan {
	var spans []textSpan
	lexer := masterLexer{text: text}
	for lexer.pos < len(text) {
		stmt, err := lexer.next()
		if err != nil {
			return nil
		}
		if len(stmt.tokens) == 0 {
			continue
		}
		words := masterWords(text, stmt.tokens)
		first := 0
		if !stmt.inheritsOwner {
			switch strings.ToUpper(words[0]) {
			case "$ORIGIN", "$TTL":
				spans = append(spans, stmt.tokens...)
				continue
			case "$INCLUDE", "$GENERATE":
				spans = append(spans, stmt.tokens[0])
				continue
			}
			first = 1
		}
		header, err := readMasterHeader(words[first:], dns.ClassINET)
		if err != nil {
			continue
		}
		end := first + header.rdataAt
		if masterRDataVisible(header.rrtype) && words[end] != `\#` {
			end = len(stmt.tokens)
		}
		spans = append(spans, stmt.tokens[:end]...)
	}
	return spans
}

func masterRDataVisible(typ uint16) bool {
	switch typ {
	case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeNS, dns.TypePTR, dns.TypeSOA, dns.TypeSRV:
		return true
	default:
		return false
	}
}
