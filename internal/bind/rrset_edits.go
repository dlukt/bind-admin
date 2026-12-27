package bind

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

var (
	ErrSourceModeRequired = errors.New("source mode is required for this RRset change")
	ErrRRsetChange        = errors.New("invalid RRset change")
)

// SourceModeError identifies a source in the snapshot that needs review in
// the source editor. MasterFile.SourceFiles supplies the original bytes.
type SourceModeError struct {
	Source Source
	Reason string
}

func (e *SourceModeError) Error() string {
	return fmt.Sprintf("%s:%d:%d: %s: %s", e.Source.File, e.Source.Line, e.Source.Column, ErrSourceModeRequired, e.Reason)
}

func (e *SourceModeError) Unwrap() error { return ErrSourceModeRequired }

// RRsetChange replaces a complete RRset. An empty RData removes the set.
// Relative owner and RDATA names are resolved against the zone apex.
type RRsetChange struct {
	RRsetKey
	TTL   uint32
	RData []string
}

// MasterFileEdit contains independent copies of the revision read and the
// proposed revision for one file. It has not been applied to disk.
type MasterFileEdit struct {
	Path   string
	Before []byte
	After  []byte

	replacements []masterReplacement
}

type masterReplacement struct {
	textSpan
	text string
}

// ProposeRRsetEdits prepares edits for all changes against one snapshot.
// It validates the complete result and checks that every edited path is
// within the write grants. The caller must still check revisions and run
// BIND candidate validation before applying any proposed edits.
func (b *Instance) ProposeRRsetEdits(ctx context.Context, m *MasterFile, changes ...RRsetChange) ([]MasterFileEdit, error) {
	return b.proposeRRsetEdits(ctx, m, "", changes)
}

// newPath is set only for a new masterfile with write access already checked
// by the declaration proposal. Its included files still require write grants.
func (b *Instance) proposeRRsetEdits(ctx context.Context, m *MasterFile, newPath string, changes []RRsetChange) ([]MasterFileEdit, error) {
	if m == nil {
		return nil, ErrRRsetChange
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	replacements, additions, err := m.planRRsetChanges(ctx, changes)
	if err != nil {
		return nil, err
	}

	expected := make([]masterRecord, 0, len(m.records)+len(additions))
	spans := make(map[string][]masterReplacement)
	for i, entry := range m.records {
		next, edited := replacements[i]
		if !edited {
			expected = append(expected, entry)
			continue
		}
		if err := m.checkRecordPosition(entry); err != nil {
			return nil, err
		}
		path := entry.source.File
		spans[path] = append(spans[path], recordReplacements(m.files[path].text, entry, next)...)
		if next != nil {
			entry.rr = next
			expected = append(expected, entry)
		}
	}
	expected = append(expected, additions...)
	if err := validateMasterRecords(m.id, m.path, expected); err != nil {
		return nil, err
	}
	if len(additions) > 0 {
		main := m.files[m.path]
		spans[m.path] = append(spans[m.path], appendRecords(main.text, additions))
	}

	var edits []MasterFileEdit
	candidateText := make(map[string]string, len(spans))
	for _, path := range m.paths {
		if len(spans[path]) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if path != newPath {
			if err := b.checkMasterWrite(m.files[path]); err != nil {
				return nil, err
			}
		}
		before := m.files[path].text
		after := spliceMasterText(before, spans[path])
		edits = append(edits, MasterFileEdit{Path: path, Before: []byte(before), After: []byte(after), replacements: spans[path]})
		candidateText[path] = after
	}
	if len(edits) > 0 {
		if err := m.checkCandidate(ctx, candidateText, expected); err != nil {
			return nil, err
		}
	}
	return edits, nil
}

func (b *Instance) checkMasterWrite(source *masterSource) error {
	allowed, err := b.write.resolve("", source.path)
	if err == nil && (!allowed.info.Mode().IsRegular() || allowed.absolute() != source.path) {
		err = errPathType
	}
	if err != nil {
		return &MasterFileError{Source: source.position(0, 0), Err: err}
	}
	return nil
}

func (m *MasterFile) planRRsetChanges(ctx context.Context, changes []RRsetChange) (map[int]dns.RR, []masterRecord, error) {
	class, _ := masterClass(m.id.Class)
	existing := make(map[RRsetKey][]int)
	for i, entry := range m.records {
		key := rrsetKey(entry.rr)
		existing[key] = append(existing[key], i)
	}
	seen := make(map[RRsetKey]bool)
	replacements := make(map[int]dns.RR)
	var additions []masterRecord
	var inputBytes int64
	recordCount := len(m.records)
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		owner, err := masterName(change.Owner, m.id.Name)
		if err != nil {
			return nil, nil, err
		}
		if !dns.IsSubDomain(m.id.Name, owner) {
			return nil, nil, ErrZoneMembership
		}
		key := RRsetKey{Owner: owner, Type: change.Type, Covers: change.Covers}
		isSignature := key.Type == dns.TypeSIG || key.Type == dns.TypeRRSIG
		if seen[key] || !validMasterType(key.Type) || (key.Covers != 0) != isSignature || change.TTL > maxMasterTTL {
			return nil, nil, ErrRRsetChange
		}
		seen[key] = true
		recordCount += len(change.RData) - len(existing[key])
		if recordCount > masterRecordLimit {
			return nil, nil, ErrMasterLimit
		}
		desired := make([]dns.RR, 0, len(change.RData))
		for _, data := range change.RData {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			inputBytes += int64(len(data))
			if inputBytes > masterReadLimit {
				return nil, nil, ErrMasterLimit
			}
			rr, err := parseReplacementRecord(m.id.Name, class, key, change.TTL, data)
			if err != nil {
				return nil, nil, err
			}
			desired = append(desired, rr)
		}

		extra := m.matchRRsetChanges(existing[key], desired, replacements)
		main := m.files[m.path]
		at := main.position(len(main.text), len(main.text))
		for _, rr := range extra {
			additions = append(additions, masterRecord{rr: rr, source: at})
		}
	}
	return replacements, additions, nil
}

func parseReplacementRecord(origin string, class uint16, key RRsetKey, ttl uint32, data string) (dns.RR, error) {
	// Give the lexer a header token so that an RDATA list can begin with
	// parentheses. Validate it as one record before giving it to miekg/dns.
	lexer := masterLexer{text: "RDATA " + data}
	stmt, err := lexer.next()
	if err != nil || len(stmt.tokens) < 2 {
		return nil, masterSyntax("invalid replacement RDATA")
	}
	if tail, err := lexer.next(); err != nil || len(tail.tokens) != 0 {
		return nil, masterSyntax("expected one replacement record")
	}
	words := masterWords(lexer.text, stmt.tokens[1:])
	rr, err := parseMasterRR(key.Owner, class, key.Type, ttl, strings.Join(words, " "), origin)
	if err != nil {
		return nil, err
	}
	if rrsetKey(rr) != key {
		return nil, ErrRRsetChange
	}
	return rr, nil
}

func sameMasterRR(a, b dns.RR) bool {
	return a.Header().Ttl == b.Header().Ttl && dns.IsDuplicate(a, b)
}

func rrPresentationData(rr dns.RR) string {
	// RR.String and RFC3597.String both put four tab-delimited header
	// fields before the RDATA.
	data := rr.String()
	for range 4 {
		_, data, _ = strings.Cut(data, "\t")
	}
	return strings.TrimSpace(data)
}

func (m *MasterFile) matchRRsetChanges(existing []int, desired []dns.RR, changes map[int]dns.RR) []dns.RR {
	// Keep records with still-present RDATA in their original positions.
	// Pair any remaining members in order before appending new records.
	byData := make(map[string][]int)
	for i, rr := range desired {
		data := rrPresentationData(rr)
		byData[data] = append(byData[data], i)
	}
	used := make([]bool, len(desired))
	var unmatched []int
	for _, i := range existing {
		old := m.records[i].rr
		data := rrPresentationData(old)
		matches := byData[data]
		if len(matches) == 0 {
			unmatched = append(unmatched, i)
			continue
		}
		j := matches[0]
		byData[data], used[j] = matches[1:], true
		if !sameMasterRR(old, desired[j]) {
			changes[i] = desired[j]
		}
	}
	var extra []dns.RR
	for i, rr := range desired {
		if used[i] {
			continue
		}
		if len(unmatched) == 0 {
			extra = append(extra, rr)
			continue
		}
		j := unmatched[0]
		unmatched = unmatched[1:]
		if !sameMasterRR(m.records[j].rr, rr) {
			changes[j] = rr
		}
	}
	for _, i := range unmatched {
		changes[i] = nil
	}
	return extra
}

func (m *MasterFile) checkRecordPosition(entry masterRecord) error {
	switch {
	case entry.generated:
		return &SourceModeError{Source: entry.source, Reason: "the record comes from a $GENERATE directive"}
	case m.visits[entry.source.File] > 1:
		return &SourceModeError{Source: entry.source, Reason: "the same source file is included more than once"}
	default:
		return nil
	}
}

func recordReplacements(text string, old masterRecord, next dns.RR) []masterReplacement {
	stmt := old.statement
	if next == nil {
		if !stmt.comment {
			return []masterReplacement{{textSpan: textSpan{stmt.lineStart, stmt.nextLine}}}
		}
		// Keep comments from removed records as standalone comments.
		edits := make([]masterReplacement, 0, len(stmt.code))
		for _, run := range stmt.code {
			edits = append(edits, masterReplacement{textSpan: run})
		}
		return edits
	}

	headerAt := 0
	if !stmt.inheritsOwner {
		headerAt++
	}
	rdataAt := headerAt + old.header.rdataAt
	var edits []masterReplacement
	if ttl := next.Header().Ttl; old.rr.Header().Ttl != ttl {
		replacement := strconv.FormatUint(uint64(ttl), 10)
		var span textSpan
		if old.header.explicit {
			span = stmt.tokens[headerAt+old.header.ttlAt]
		} else {
			typeStart := stmt.tokens[rdataAt-1].start
			span = textSpan{typeStart, typeStart}
			replacement += " "
		}
		edits = append(edits, masterReplacement{textSpan: span, text: replacement})
	}
	if !dns.IsDuplicate(old.rr, next) {
		data := rrPresentationData(next)
		// Replace RDATA tokens while retaining parentheses, comments and
		// line breaks between them. Merge runs within a physical line.
		tokens := stmt.tokens[rdataAt:]
		run := tokens[0]
		for _, token := range tokens[1:] {
			if strings.Trim(text[run.end:token.start], " \t") == "" {
				run.end = token.end
				continue
			}
			edits = append(edits, masterReplacement{textSpan: run, text: data})
			run, data = token, ""
		}
		edits = append(edits, masterReplacement{textSpan: run, text: data})
	}
	return edits
}

func appendRecords(text string, additions []masterRecord) masterReplacement {
	newline := "\n"
	if firstLine, _, ok := strings.Cut(text, "\n"); ok && strings.HasSuffix(firstLine, "\r") {
		newline = "\r\n"
	}
	var added strings.Builder
	if text != "" && !strings.HasSuffix(text, "\n") {
		added.WriteString(newline)
	}
	for _, entry := range additions {
		added.WriteString(strings.TrimSpace(entry.rr.String()))
		added.WriteString(newline)
	}
	return masterReplacement{textSpan: textSpan{len(text), len(text)}, text: added.String()}
}

func spliceMasterText(text string, edits []masterReplacement) string {
	slices.SortStableFunc(edits, func(a, b masterReplacement) int {
		if a.start == b.start {
			return a.end - b.end
		}
		return a.start - b.start
	})
	var out strings.Builder
	pos := 0
	for _, edit := range edits {
		out.WriteString(text[pos:edit.start])
		out.WriteString(edit.text)
		pos = edit.end
	}
	out.WriteString(text[pos:])
	return out.String()
}

func (m *MasterFile) scanCandidate(ctx context.Context, texts map[string]string) (*MasterFile, error) {
	return m.scanCandidateFrom(ctx, texts, nil)
}

func (m *MasterFile) scanCandidateFrom(ctx context.Context, texts map[string]string, load masterLoader) (*MasterFile, error) {
	return scanMasterFile(ctx, m.id, m.path, func(name string, remaining int64) (string, string, error) {
		path := m.targets[name]
		if name == m.path {
			path = name
		}
		var text string
		if base := m.files[path]; base != nil {
			text = base.text
		} else if load != nil {
			var err error
			path, text, err = load(name, remaining)
			if err != nil {
				return "", "", err
			}
		} else {
			return "", "", ErrRRsetChange
		}
		if edited, ok := texts[path]; ok {
			text = edited
		}
		return path, text, nil
	})
}

func (m *MasterFile) checkCandidate(ctx context.Context, texts map[string]string, expected []masterRecord) error {
	result, err := m.scanCandidate(ctx, texts)
	if err != nil {
		if errors.Is(err, ErrMasterLimit) || ctx.Err() != nil {
			return err
		}
		var diagnostic *MasterFileError
		at := Source{File: m.path, Line: 1, Column: 1}
		if errors.As(err, &diagnostic) {
			at.File = diagnostic.Source.File
		}
		return &SourceModeError{Source: at, Reason: "the proposed text no longer has the same parsing context"}
	}
	for i, want := range expected {
		if i >= len(result.records) || !sameMasterRR(want.rr, result.records[i].rr) {
			return &SourceModeError{Source: want.source, Reason: "the edit changes another record's inherited owner or TTL"}
		}
	}
	if len(expected) != len(result.records) {
		at := m.files[m.path].position(0, 0)
		return &SourceModeError{Source: at, Reason: "the edit changes the number of records outside the selected RRset"}
	}
	return nil
}
