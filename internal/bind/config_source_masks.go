package bind

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// A protection span records the parser role of the text as well as its byte
// range. A placeholder may move as the file is edited, but its original
// content must still be protected for the same reason in the candidate.
type configSourceMask struct {
	textSpan
	kind string
}

func (scan *configScan) configSourceSecrets() map[string][]configSourceMask {
	masks := make(map[string][]configSourceMask)
	var collect func([]configStatement)
	collect = func(stmts []configStatement) {
		for _, stmt := range stmts {
			switch stmt.keyword {
			case "secret", "cookie-secret", "key-file", "cert-file", "ca-file", "dhparam-file",
				"session-keyfile", "pkcs11-uri", "database", "plugin", "dyndb", "dnsrps-options":
				scan.maskConfigArguments(masks, stmt)
			}
			for _, provider := range stmt.rpzProviderOptions {
				scan.addConfigSourceMask(masks, provider.start, provider.end, "dnsrps-options")
			}
			collect(stmt.body)
		}
	}
	collect(scan.statements)
	for _, entries := range masks {
		slices.SortFunc(entries, compareConfigSourceMask)
	}
	return masks
}

func (scan *configScan) maskConfigArguments(masks map[string][]configSourceMask, stmt configStatement) {
	start, end := stmt.argument, stmt.end
	end.offset-- // Keep the terminating semicolon visible.
	if stmt.hasBlock() {
		if isOpaqueBlock(stmt.keyword) {
			if start.file == nil {
				start = stmt.open
			}
		} else {
			end = stmt.open
		}
	}
	scan.addConfigSourceMask(masks, start, end, stmt.keyword)
}

func (scan *configScan) addConfigSourceMask(masks map[string][]configSourceMask, start, end configPosition, kind string) {
	if start.file == nil {
		return
	}
	add := func(from configPosition, end int) {
		if from.offset < end {
			path := from.file.path
			masks[path] = append(masks[path], configSourceMask{textSpan{from.offset, end}, kind})
		}
	}
	// The argument or opaque text can start in a fragment and finish in
	// its caller. No new include is opened while consuming these tokens.
	for start.include != end.include {
		add(start, len(start.file.text))
		start = scan.includes[start.include-1].resume
	}
	add(start, end.offset)
}

func compareConfigSourceMask(a, b configSourceMask) int {
	if order := cmp.Compare(a.start, b.start); order != 0 {
		return order
	}
	if order := cmp.Compare(b.end, a.end); order != 0 {
		return order
	}
	return cmp.Compare(a.kind, b.kind)
}

func configCommentMasks(text string) []configSourceMask {
	var masks []configSourceMask
	for offset := 0; offset < len(text); {
		token, rest, err := nextConfigToken(text[offset:])
		end := offset + token.offset
		for offset < end {
			trivia := text[offset:end]
			head := strings.TrimLeft(trivia, " \t\r\n\f")
			offset += len(trivia) - len(head)
			if head == "" {
				break
			}
			size := len(head)
			if strings.HasPrefix(head, "/*") {
				size = strings.Index(head[2:], "*/") + 4
			} else if before, _, found := strings.Cut(head, "\n"); found {
				size = len(strings.TrimSuffix(before, "\r"))
			}
			masks = append(masks, configSourceMask{textSpan{offset, offset + size}, "comment"})
			offset += size
		}
		if err != nil || token.kind == 0 {
			break
		}
		offset = len(text) - len(rest)
	}
	return masks
}

type configSourceProjection struct {
	original string
	text     string
	prefix   string
	masks    []configSourceMask
}

func projectConfigSource(text string, secrets []configSourceMask) configSourceProjection {
	masks := append(configCommentMasks(text), secrets...)
	slices.SortFunc(masks, compareConfigSourceMask)
	// A protected argument may itself contain a comment.
	spans := masks[:0]
	for _, mask := range masks {
		if len(spans) == 0 || mask.start >= spans[len(spans)-1].end {
			spans = append(spans, mask)
		} else if last := &spans[len(spans)-1]; mask.end > last.end {
			last.end = mask.end
		}
	}
	prefix := "/* [redacted:"
	for strings.Contains(text, prefix) {
		prefix = "/* " + prefix
	}
	p := configSourceProjection{original: text, prefix: prefix, masks: spans}
	p.text = p.render(true)
	return p
}

func (p configSourceProjection) marker(index int) string {
	return fmt.Sprintf("%s%d] */", p.prefix, index+1)
}

func (p configSourceProjection) redacted() string { return p.render(false) }

func (p configSourceProjection) render(editor bool) string {
	var out strings.Builder
	offset := 0
	for i, mask := range p.masks {
		out.WriteString(p.original[offset:mask.start])
		marker := draftMasked
		if editor {
			marker = p.marker(i)
		}
		out.WriteString(marker)
		for _, ending := range sourceLineEndings(p.original[mask.start:mask.end]) {
			out.WriteString(ending)
		}
		offset = mask.end
	}
	out.WriteString(p.original[offset:])
	return out.String()
}

func (p configSourceProjection) restore(text string) (string, []configSourceMask, error) {
	text = restoreSourceLineEndings(p.text, text)
	var out strings.Builder
	var spans []configSourceMask
	for i, mask := range p.masks {
		before, tail, found := strings.Cut(text, p.marker(i))
		if !found || strings.Contains(before, p.prefix) {
			return "", nil, ErrConfigSourceMasked
		}
		raw := p.original[mask.start:mask.end]
		// The placeholder includes blank lines for a multiline value.
		for range sourceLineEndings(raw) {
			switch {
			case strings.HasPrefix(tail, "\r\n"):
				tail = tail[2:]
			case strings.HasPrefix(tail, "\n"), strings.HasPrefix(tail, "\r"):
				tail = tail[1:]
			default:
				return "", nil, ErrConfigSourceMasked
			}
		}
		out.WriteString(before)
		start := out.Len()
		out.WriteString(raw)
		spans = append(spans, configSourceMask{textSpan{start, out.Len()}, mask.kind})
		text = tail
	}
	if strings.Contains(text, p.prefix) {
		return "", nil, ErrConfigSourceMasked
	}
	out.WriteString(text)
	return out.String(), spans, nil
}

func keepsConfigSourceMasks(restored, candidate []configSourceMask) bool {
	index := 0
	for _, mask := range candidate {
		if index < len(restored) && mask == restored[index] {
			index++
		} else if mask.kind != "comment" {
			return false
		}
	}
	return index == len(restored)
}
