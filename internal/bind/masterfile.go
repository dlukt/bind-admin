package bind

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

var (
	ErrMasterSyntax = errors.New("invalid masterfile syntax")
	ErrMasterLimit  = errors.New("masterfile exceeds the read or expansion limits")
	ErrMasterCycle  = errors.New("masterfile include cycle")
)

const (
	masterReadLimit   = 64 << 20
	masterRecordLimit = 250_000
	maxMasterTTL      = 1<<31 - 1
)

// MasterFileError identifies a source location without exposing parser input
// in the diagnostic.
type MasterFileError struct {
	Source Source
	Err    error
}

func (e *MasterFileError) Error() string {
	return fmt.Sprintf("%s:%d:%d: %s", e.Source.File, e.Source.Line, e.Source.Column, e.Err)
}

func (e *MasterFileError) Unwrap() error { return e.Err }

// MasterFileSource is a snapshot of a masterfile or an included file.
type MasterFileSource struct {
	Path string
	Text []byte
}

// MasterFile is a text zone snapshot. Its source bytes can be used by a
// source editor and to record base revisions for all read dependencies.
type MasterFile struct {
	syntheticPositions bool
	id                 ZoneID
	path               string
	files              map[string]*masterSource
	paths              []string
	includes           []Include
	targets            map[string]string
	visits             map[string]int
	records            []masterRecord
}

func (m *MasterFile) Zone() ZoneID { return m.id }

func (m *MasterFile) Path() string { return m.path }

// SourceFiles returns independent copies, with the main file first and
// included files in first encounter order.
func (m *MasterFile) SourceFiles() []MasterFileSource {
	files := make([]MasterFileSource, 0, len(m.paths))
	for _, path := range m.paths {
		files = append(files, MasterFileSource{Path: path, Text: []byte(m.files[path].text)})
	}
	return files
}

// Includes returns the include occurrences in BIND parse order.
func (m *MasterFile) Includes() []Include { return slices.Clone(m.includes) }

type masterSource struct {
	path  string
	text  string
	lines []int
}

func (f *masterSource) position(start, end int) Source {
	line := sort.SearchInts(f.lines, start+1)
	return Source{File: f.path, Offset: start, End: end, Line: line, Column: start - f.lines[line-1] + 1}
}

type masterRecord struct {
	rr        dns.RR
	source    Source
	statement masterStatement
	header    masterHeader
	generated bool
}

type masterLoader func(name string, remaining int64) (path, text string, err error)

type masterScanner struct {
	master     *MasterFile
	class      uint16
	load       masterLoader
	active     map[string]bool
	remaining  int64
	ttl        uint32
	hasTTL     bool
	defaultTTL bool
}

type masterContext struct {
	origin string
	owner  string
}

// ReadMasterFile reads a text primary masterfile and its includes using the
// instance read grants. Pass the inventory's final working directory, or
// leave it empty to resolve the directory from named.conf.
func (b *Instance) ReadMasterFile(ctx context.Context, workingDir string, id ZoneID, path string) (*MasterFile, error) {
	id, err := NewZoneID(id.View, id.Class, id.Name)
	if err != nil {
		return nil, err
	}
	if workingDir == "" {
		workingDir, err = b.WorkingDirectory(ctx)
		if err != nil {
			return nil, err
		}
	}
	if !filepath.IsAbs(workingDir) || !validPath(workingDir) {
		return nil, errInvalidPath
	}
	return scanMasterFile(ctx, id, path, func(name string, remaining int64) (string, string, error) {
		return b.loadMasterSource(workingDir, name, remaining)
	})
}

func (b *Instance) loadMasterSource(workingDir, name string, remaining int64) (string, string, error) {
	file, resolved, err := b.OpenRead(workingDir, name)
	if err != nil {
		return "", "", err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, remaining+1))
	return resolved, string(data), err
}

func scanMasterFile(ctx context.Context, id ZoneID, name string, load masterLoader) (*MasterFile, error) {
	m := &MasterFile{
		id:      id,
		files:   make(map[string]*masterSource),
		targets: make(map[string]string),
		visits:  make(map[string]int),
	}
	class, _ := masterClass(id.Class)
	scan := masterScanner{
		master: m, class: class, load: load,
		active: make(map[string]bool), remaining: masterReadLimit,
	}
	if err := scan.file(ctx, name, masterContext{origin: id.Name}, 0); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *masterScanner) source(name string) (*masterSource, error) {
	if len(s.active) >= includeDepth || s.remaining < 1 {
		return nil, ErrMasterLimit
	}
	if path, ok := s.master.targets[name]; ok {
		return s.master.files[path], nil
	}
	path, text, err := s.load(name, s.remaining)
	if err != nil {
		return nil, err
	}
	if int64(len(text)) > s.remaining {
		return nil, ErrMasterLimit
	}
	file := s.master.files[path]
	if file == nil {
		file = &masterSource{path: path, text: text, lines: []int{0}}
		for offset := 0; offset < len(text); offset++ {
			if text[offset] == '\n' {
				file.lines = append(file.lines, offset+1)
			}
		}
		s.master.files[path] = file
		s.master.paths = append(s.master.paths, path)
	}
	s.master.targets[name] = path
	return file, nil
}

func (s *masterScanner) file(ctx context.Context, name string, state masterContext, include int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	at := Source{File: name, Line: 1, Column: 1}
	if include > 0 {
		at = s.master.includes[include-1].Source
	}
	file, err := s.source(name)
	if err != nil {
		return &MasterFileError{Source: at, Err: err}
	}
	if s.active[file.path] {
		return &MasterFileError{Source: at, Err: ErrMasterCycle}
	}
	// Charge repeated reads as well, including an empty file occurrence.
	s.remaining -= max(int64(len(file.text)), 1)
	if s.remaining < 0 {
		return &MasterFileError{Source: at, Err: ErrMasterLimit}
	}
	s.active[file.path] = true
	defer delete(s.active, file.path)
	s.master.visits[file.path]++
	if include == 0 {
		s.master.path = file.path
	} else {
		s.master.includes[include-1].Target = file.path
	}

	lexer := masterLexer{text: file.text}
	for lexer.pos < len(lexer.text) {
		if err := ctx.Err(); err != nil {
			return err
		}
		stmt, err := lexer.next()
		if err != nil {
			at := file.position(lexer.pos, lexer.pos)
			return &MasterFileError{Source: at, Err: masterSyntax(err.Error())}
		}
		if len(stmt.tokens) == 0 {
			continue
		}
		at := file.position(stmt.tokens[0].start, stmt.code[len(stmt.code)-1].end)
		words := masterWords(file.text, stmt.tokens)
		if err := s.statement(ctx, &state, at, stmt, words, include); err != nil {
			var diagnostic *MasterFileError
			if errors.As(err, &diagnostic) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return err
			}
			return &MasterFileError{Source: at, Err: err}
		}
	}
	return nil
}

func (s *masterScanner) statement(ctx context.Context, state *masterContext, at Source, stmt masterStatement, words []string, parent int) error {
	if stmt.inheritsOwner {
		// BIND treats an indented first token as a TTL, class or type,
		// including when the token is spelled like a directive.
		return s.record(*state, at, stmt, state.owner, words, false)
	}

	switch strings.ToUpper(words[0]) {
	case "$ORIGIN":
		if len(words) != 2 || strings.HasPrefix(words[1], quote) {
			return masterSyntax("$ORIGIN requires one unquoted DNS name")
		}
		name, err := masterName(words[1], state.origin)
		if err != nil {
			return err
		}
		state.origin = name
	case "$TTL":
		if len(words) != 2 {
			return masterSyntax("$TTL requires one TTL")
		}
		ttl, ok := masterTTL(words[1])
		if !ok {
			return masterSyntax("invalid $TTL value")
		}
		s.ttl, s.hasTTL, s.defaultTTL = ttl, true, true
	case "$INCLUDE":
		if len(words) < 2 || len(words) > 3 {
			return masterSyntax("$INCLUDE requires a path and an optional origin")
		}
		child := *state
		if len(words) == 3 {
			origin, err := masterName(words[2], state.origin)
			if err != nil {
				return err
			}
			child.origin = origin
		}
		name := masterUnquote(words[1])
		if !validPath(name) {
			return errInvalidPath
		}
		s.master.includes = append(s.master.includes, Include{Source: at, Name: name, Parent: parent})
		return s.file(ctx, name, child, len(s.master.includes))
	case "$GENERATE":
		return s.generate(ctx, *state, at, stmt, words[1:])
	default:
		if strings.HasPrefix(words[0], "$") {
			return masterSyntax("unknown masterfile directive")
		}
		owner, err := masterName(masterUnquote(words[0]), state.origin)
		if err != nil {
			return err
		}
		state.owner = owner
		return s.record(*state, at, stmt, owner, words[1:], false)
	}
	return nil
}

func masterName(value, origin string) (string, error) {
	if value == "" {
		return "", masterSyntax("missing DNS name")
	}
	if !validDNSEscapes(value) {
		return "", masterSyntax("invalid DNS name escape")
	}
	if value == "@" {
		return origin, nil
	}
	if !dns.IsFqdn(value) && origin != "." {
		value += "." + origin
	}
	name, err := canonicalZoneName(value)
	if err != nil {
		return "", masterSyntax("invalid DNS name")
	}
	return name, nil
}

func masterTTL(word string) (uint32, bool) {
	var total uint64
	for word != "" {
		end := 0
		for end < len(word) && word[end] >= '0' && word[end] <= '9' {
			end++
		}
		amount, err := strconv.ParseUint(word[:end], 10, 31)
		if err != nil {
			return 0, false
		}
		word = word[end:]
		if word != "" {
			unit := strings.IndexByte("smhdw", word[0]|0x20)
			if unit < 0 {
				return 0, false
			}
			amount *= [...]uint64{1, 60, 3600, 86400, 604800}[unit]
			word = word[1:]
		}
		total += amount
		if total > maxMasterTTL {
			return 0, false
		}
	}
	return uint32(total), true
}

func masterClass(value string) (uint16, bool) {
	value = strings.ToUpper(value)
	if number, ok := strings.CutPrefix(value, "CLASS"); ok {
		class, err := strconv.ParseUint(number, 10, 16)
		return uint16(class), err == nil
	}
	class, ok := dns.StringToClass[value]
	return class, ok
}

func masterType(value string) (uint16, bool) {
	value = strings.ToUpper(value)
	if number, ok := strings.CutPrefix(value, "TYPE"); ok {
		t, err := strconv.ParseUint(number, 10, 16)
		return uint16(t), err == nil
	}
	t, ok := dns.StringToType[value]
	return t, ok
}

func validMasterType(t uint16) bool {
	switch t {
	case dns.TypeNone, dns.TypeOPT, dns.TypeTKEY, dns.TypeTSIG, dns.TypeIXFR, dns.TypeAXFR, dns.TypeMAILB, dns.TypeMAILA, dns.TypeANY:
		return false
	default:
		return true
	}
}

type masterHeader struct {
	class    uint16
	rrtype   uint16
	ttl      uint32
	explicit bool
	ttlAt    int
	rdataAt  int
}

func readMasterHeader(words []string, defaultClass uint16) (masterHeader, error) {
	h := masterHeader{class: defaultClass}
	hasClass := false
	for i, word := range words {
		if class, ok := masterClass(word); ok && !hasClass {
			h.class, hasClass = class, true
		} else if ttl, ok := masterTTL(word); ok && !h.explicit {
			h.ttl, h.explicit, h.ttlAt = ttl, true, i
		} else if t, ok := masterType(word); ok && validMasterType(t) {
			h.rrtype, h.rdataAt = t, i+1
			if h.rdataAt >= len(words) {
				return masterHeader{}, masterSyntax("missing RDATA")
			}
			return h, nil
		} else {
			break
		}
	}
	return masterHeader{}, masterSyntax("expected a record type with an optional TTL and class")
}

func (s *masterScanner) record(state masterContext, at Source, stmt masterStatement, owner string, words []string, generated bool) error {
	h, err := readMasterHeader(words, s.class)
	if err != nil {
		return err
	}
	return s.addRecord(state, at, stmt, owner, h, strings.Join(words[h.rdataAt:], " "), generated)
}

func (s *masterScanner) addRecord(state masterContext, at Source, stmt masterStatement, owner string, h masterHeader, rdata string, generated bool) error {
	if owner == "" {
		return masterSyntax("record has no owner to inherit")
	}
	if len(s.master.records) >= masterRecordLimit {
		return ErrMasterLimit
	}
	ttl := h.ttl
	if !h.explicit {
		if !s.hasTTL && h.rrtype != dns.TypeSOA {
			return masterSyntax("record has no TTL to inherit")
		}
		ttl = s.ttl
	}
	rr, err := parseMasterRR(owner, h.class, h.rrtype, ttl, rdata, state.origin)
	if err != nil {
		return err
	}
	switch {
	case h.explicit && !s.defaultTTL:
		s.ttl, s.hasTTL = ttl, true
	case !s.hasTTL:
		// Old masterfiles can establish their first default from SOA MINIMUM.
		soa := rr.(*dns.SOA)
		if soa.Minttl > maxMasterTTL {
			return masterSyntax("invalid SOA minimum TTL")
		}
		soa.Hdr.Ttl = soa.Minttl
		s.ttl, s.hasTTL, s.defaultTTL = soa.Minttl, true, true
	}
	s.master.records = append(s.master.records, masterRecord{rr: rr, source: at, statement: stmt, header: h, generated: generated})
	return nil
}

func parseMasterRR(owner string, class, rrtype uint16, ttl uint32, rdata, origin string) (dns.RR, error) {
	if strings.TrimSpace(rdata) == "" {
		return nil, masterSyntax("missing RDATA")
	}
	// No DNS parser in this package is given permission to open an include.
	line := fmt.Sprintf("%s %d %s %s %s\n", owner, ttl, dns.Class(class), dns.Type(rrtype), rdata)
	parser := dns.NewZoneParser(strings.NewReader(line), origin, "")
	rr, ok := parser.Next()
	if !ok || rr.Header().Name != owner || rr.Header().Class != class || rr.Header().Rrtype != rrtype {
		return nil, masterSyntax("invalid RDATA")
	}
	if _, more := parser.Next(); more || parser.Err() != nil {
		return nil, masterSyntax("expected one record")
	}

	// Some RDATA parsers defer validation of wire encodings such as base64.
	size := dns.Len(rr)
	const maxRRBytes = 65535 + 255 + 10
	if size > maxRRBytes {
		return nil, masterSyntax("RDATA exceeds the DNS wire limit")
	}
	encodedLength := rr.Header().Rdlength
	wire := make([]byte, size)
	end, err := dns.PackRR(rr, wire, 0, nil, false)
	if err != nil {
		return nil, masterSyntax("invalid RDATA wire encoding")
	}
	if _, opaque := rr.(*dns.RFC3597); !opaque && strings.HasPrefix(rdata, "\\# ") &&
		(encodedLength != rr.Header().Rdlength || encodedLength == 0 && rrtype != dns.TypeNULL && rrtype != dns.TypeAPL) {
		return nil, masterSyntax("invalid RFC 3597 RDATA length")
	}
	rr, _, err = dns.UnpackRR(wire[:end], 0)
	if err != nil {
		return nil, masterSyntax("invalid RDATA wire encoding")
	}
	return rr, nil
}

func masterSyntax(detail string) error { return fmt.Errorf("%w: %s", ErrMasterSyntax, detail) }
