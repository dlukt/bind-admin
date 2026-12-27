package bind

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/miekg/dns"
	"github.com/sergi/go-diff/diffmatchpatch"
)

var (
	ErrMasterSourceTarget = errors.New("the masterfile source is not available for editing")
	ErrMasterSourceMask   = errors.New("a redacted source value was changed or moved out of its context")
	ErrMasterSourceStale  = fmt.Errorf("%w: the edited masterfile source revision changed", ErrDraftConflict)
)

// MasterSourceChange submits the visible editor text for one source in an
// existing static primary zone. The revision is opaque to the caller.
type MasterSourceChange struct {
	Path     string `json:"path"`
	Revision string `json:"revision"`
	Text     string `json:"text"`
}

// EditableMasterSource presents one file in a masterfile's include tree.
type EditableMasterSource struct {
	Path     string
	Revision string
	Text     string
}

// EditableMasterSourcePaths lists the sources within the instance write roots.
func (b *Instance) EditableMasterSourcePaths(master *MasterFile) []string {
	var paths []string
	for _, path := range master.paths {
		if b.checkMasterWrite(master.files[path]) == nil {
			paths = append(paths, path)
		}
	}
	return paths
}

func (b *Instance) EditableMasterSource(master *MasterFile, path string) (EditableMasterSource, error) {
	source := master.files[path]
	if source == nil {
		return EditableMasterSource{}, ErrMasterSourceTarget
	}
	if err := b.checkMasterWrite(source); err != nil {
		return EditableMasterSource{}, err
	}
	if len(source.text) > masterSourceLimit {
		return EditableMasterSource{}, ErrDraftLimit
	}
	revision := b.masterSourceRevision(master, path)
	projection, err := projectMasterSource(source.text, revision)
	if err != nil {
		return EditableMasterSource{}, err
	}
	if len(projection.text) > masterSourceLimit {
		return EditableMasterSource{}, ErrDraftLimit
	}
	if !utf8.ValidString(projection.text) || strings.ContainsRune(projection.text, 0) {
		return EditableMasterSource{}, ErrMasterSourceTarget
	}
	return EditableMasterSource{Path: path, Revision: revision, Text: normalizeSourceNewlines(projection.text)}, nil
}

// Limit the browser editor independently of the masterfile and expansion
// limits. Both URL-encoded and Datastar forms use the bounded preview route.
const masterSourceLimit = 256 << 10

func (b *Instance) masterSourceRevision(master *MasterFile, path string) string {
	mac := hmac.New(sha256.New, b.masterSourceKey[:])
	fmt.Fprintf(mac, "%q %q %q %q %q\n", master.id.View, master.id.Class, master.id.Name, master.path, path)
	for _, name := range slices.Sorted(maps.Keys(master.targets)) {
		fmt.Fprintf(mac, "%q %q\n", name, master.targets[name])
	}
	for _, name := range master.paths {
		fmt.Fprintf(mac, "%q %x\n", name, sha256.Sum256([]byte(master.files[name].text)))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

type masterMaskKind uint8

const (
	masterCommentMask masterMaskKind = iota
	masterIncludeMask
	masterRDataMask
)

type masterSourceMask struct {
	textSpan
	kind masterMaskKind
}

// The editor uses the diff's RDATA policy. It also exposes the range and
// ordinary name/address operands of $GENERATE so its expansion can be edited.
func masterSourceMasks(text string) ([]masterSourceMask, error) {
	var spans []masterSourceMask
	lexer := masterLexer{text: text, onComment: func(span textSpan) {
		spans = append(spans, masterSourceMask{textSpan: span, kind: masterCommentMask})
	}}
	for lexer.pos < len(text) {
		stmt, err := lexer.next()
		if err != nil {
			return nil, &MasterFileError{Source: Source{Line: strings.Count(text[:lexer.pos], "\n") + 1}, Err: ErrMasterSyntax}
		}
		if len(stmt.tokens) == 0 {
			continue
		}
		words := masterWords(text, stmt.tokens)
		first := 0
		if !stmt.inheritsOwner {
			first = 1
			switch strings.ToUpper(words[0]) {
			case "$ORIGIN", "$TTL":
				continue
			case "$INCLUDE":
				if len(words) > 1 {
					spans = append(spans, masterSourceMask{textSpan: stmt.tokens[1], kind: masterIncludeMask})
				}
				continue
			case "$GENERATE":
				if len(words) < 4 {
					continue
				}
				first = 3
			}
		}
		header, err := readMasterHeader(words[first:], dns.ClassINET)
		if err != nil {
			continue
		}
		start := first + header.rdataAt
		if masterRDataVisible(header.rrtype) && !strings.HasPrefix(masterUnquote(words[start]), `\#`) {
			continue
		}
		for _, token := range stmt.tokens[start:] {
			spans = append(spans, masterSourceMask{textSpan: token, kind: masterRDataMask})
		}
	}
	slices.SortFunc(spans, func(a, b masterSourceMask) int { return a.start - b.start })
	return spans, nil
}

type hiddenMasterText struct {
	text string
	kind masterMaskKind
}

type projectedMasterSource struct {
	text   string
	prefix string
	hidden []hiddenMasterText
}

func projectMasterSource(text, revision string) (projectedMasterSource, error) {
	spans, err := masterSourceMasks(text)
	if err != nil {
		return projectedMasterSource{}, err
	}
	projection := projectedMasterSource{prefix: "[redacted:" + revision[:12] + ":"}
	var visible strings.Builder
	end := 0
	for _, span := range spans {
		visible.WriteString(text[end:span.start])
		// BIND ends comments at LF. Keep any bare CR inside a
		// protected value instead of exposing it as an editor newline.
		for line := range strings.SplitAfterSeq(text[span.start:span.end], "\n") {
			value, ending := line, ""
			if withoutLF, ok := strings.CutSuffix(line, "\n"); ok {
				value = strings.TrimSuffix(withoutLF, "\r")
				ending = line[len(value):]
			}
			if value != "" {
				visible.WriteString(projection.prefix)
				visible.WriteString(strconv.Itoa(len(projection.hidden) + 1))
				visible.WriteByte(']')
				projection.hidden = append(projection.hidden, hiddenMasterText{text: value, kind: span.kind})
			}
			visible.WriteString(ending)
		}
		end = span.end
	}
	visible.WriteString(text[end:])
	projection.text = visible.String()
	return projection, nil
}

func (p projectedMasterSource) restore(input string) (string, error) {
	var text strings.Builder
	used := make([]bool, len(p.hidden))
	var restored []masterSourceMask
	for {
		plain, tail, found := strings.Cut(input, p.prefix)
		text.WriteString(plain)
		if !found {
			break
		}
		number, rest, closed := strings.Cut(tail, "]")
		index, err := strconv.Atoi(number)
		if !closed || err != nil || index < 1 || index > len(p.hidden) || used[index-1] || strconv.Itoa(index) != number {
			return "", ErrMasterSourceMask
		}
		used[index-1] = true
		value := p.hidden[index-1]
		start := text.Len()
		text.WriteString(value.text)
		restored = append(restored, masterSourceMask{textSpan: textSpan{start, text.Len()}, kind: value.kind})
		input = rest
	}
	result := text.String()
	if len(restored) == 0 {
		return result, nil
	}
	protected, err := masterSourceMasks(result)
	if err != nil {
		return "", err
	}
	for _, span := range restored {
		for len(protected) != 0 && protected[0].end <= span.start {
			protected = protected[1:]
		}
		if len(protected) == 0 || !protected[0].contains(span) {
			return "", ErrMasterSourceMask
		}
	}
	return result, nil
}

func (protected masterSourceMask) contains(restored masterSourceMask) bool {
	if protected.kind != restored.kind {
		return false
	}
	if protected.kind == masterIncludeMask {
		return protected.textSpan == restored.textSpan
	}
	return protected.start <= restored.start && protected.end >= restored.end
}

// Keep whole-line replacements so the draft preview only shows changed lines
// and the SOA serial patch can still address the proposed source.
func masterSourceReplacements(before, after string) []masterReplacement {
	if before == after {
		return nil
	}
	differ := diffmatchpatch.New()
	old, next, lines := differ.DiffLinesToRunes(before, after)
	diffs := differ.DiffCharsToLines(differ.DiffMainRunes(old, next, false), lines)
	var edits []masterReplacement
	start, end := 0, 0
	var inserted strings.Builder
	appendEdit := func() {
		if start != end || inserted.Len() != 0 {
			edits = append(edits, masterReplacement{textSpan: textSpan{start, end}, text: inserted.String()})
			inserted.Reset()
		}
	}
	for _, diff := range diffs {
		switch diff.Type {
		case diffmatchpatch.DiffEqual:
			appendEdit()
			end += len(diff.Text)
			start = end
		case diffmatchpatch.DiffDelete:
			end += len(diff.Text)
		case diffmatchpatch.DiffInsert:
			inserted.WriteString(diff.Text)
		}
	}
	appendEdit()
	return edits
}

func (d *draftBuilder) planMasterSource(ctx context.Context, master *MasterFile, change MasterSourceChange) (MasterFileEdit, error) {
	if !hmac.Equal([]byte(change.Revision), []byte(d.instance.masterSourceRevision(master, change.Path))) {
		return MasterFileEdit{}, ErrMasterSourceStale
	}
	source := master.files[change.Path]
	if source == nil {
		return MasterFileEdit{}, ErrMasterSourceTarget
	}
	if err := d.instance.checkMasterWrite(source); err != nil {
		return MasterFileEdit{}, err
	}
	if len(change.Text) > masterSourceLimit*2 || len(source.text) > masterSourceLimit {
		return MasterFileEdit{}, ErrDraftLimit
	}
	if !utf8.ValidString(change.Text) || strings.ContainsRune(change.Text, 0) {
		return MasterFileEdit{}, ErrMasterSyntax
	}
	projection, err := projectMasterSource(source.text, change.Revision)
	if err != nil {
		return MasterFileEdit{}, err
	}
	// Restore browser-normalized newlines before expanding protected bytes.
	// The masks must still be protected in the exact text that BIND will read.
	visible := restoreSourceLineEndings(projection.text, change.Text)
	text, err := projection.restore(visible)
	if err != nil {
		var diagnostic *MasterFileError
		if errors.As(err, &diagnostic) {
			diagnostic.Source.File = change.Path
		}
		return MasterFileEdit{}, err
	}
	if err := ctx.Err(); err != nil {
		return MasterFileEdit{}, err
	}
	edits := masterSourceReplacements(source.text, text)
	return MasterFileEdit{Path: change.Path, Before: []byte(source.text), After: []byte(text), replacements: edits}, nil
}

// Resolve new include operands using the same read roots and working directory
// as the original zone. Both their operands and bytes are guarded by the draft.
func (d *draftBuilder) scanDraftMaster(ctx context.Context, base *MasterFile, texts map[string]string) (*MasterFile, error) {
	candidate, err := base.scanCandidateFrom(ctx, texts, func(name string, remaining int64) (string, string, error) {
		path, text, err := d.instance.loadMasterSource(d.inventory.WorkingDirectory, name, min(remaining, d.remaining))
		if err != nil {
			return "", "", err
		}
		if size := int64(len(text)); size > d.remaining {
			return "", "", ErrDraftLimit
		} else {
			d.remaining -= size
		}
		if err := d.rememberBase(FileRevision{Path: path, Exists: true, Digest: sha256.Sum256([]byte(text))}); err != nil {
			return "", "", err
		}
		if edit := d.files[path]; edit != nil {
			if edit.config {
				return "", "", ErrDraftConflict
			}
			text = edit.after
		}
		return path, text, nil
	})
	if err != nil {
		return nil, err
	}
	for name, path := range candidate.targets {
		if err := d.rememberMasterTarget(name, path); err != nil {
			return nil, err
		}
	}
	return candidate, nil
}
