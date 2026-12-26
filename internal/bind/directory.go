package bind

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dlukt/namedconf"
)

var (
	errConfigSyntax = errors.New("invalid configuration syntax")
	errIncludeCycle = errors.New("configuration include cycle")
	errConfigLimit  = errors.New("configuration exceeds the include limits")
)

const (
	configReadLimit = 64 << 20
	includeDepth    = 64
)

// WorkingDirectory reads the directory directive in BIND's parse order, so
// relative includes use the directory active when BIND encounters them.
func (b *Instance) WorkingDirectory(ctx context.Context) (string, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return "", err
	}
	return scan.directory, nil
}

type configFile struct {
	path     string
	text     string
	lines    []int
	fragment bool
	syntax   *namedconf.File
}

func (f *configFile) source(start, end int) Source {
	line := sort.SearchInts(f.lines, start+1)
	return Source{
		File: f.path, Offset: start, End: end,
		Line: line, Column: start - f.lines[line-1] + 1,
	}
}

type configInput struct {
	file    *configFile
	offset  int
	include int
	depth   int
}

type configScan struct {
	instance  *Instance
	open      func(directory, name string) (io.ReadCloser, string, error)
	directory string
	active    map[string]bool
	inputs    []configInput
	remaining int64
	set       bool

	main       string
	files      map[string]*configFile
	paths      []string
	includes   []Include
	statements []configStatement
}

func (b *Instance) scanConfig(ctx context.Context) (*configScan, error) {
	return b.scanConfigFrom(ctx, func(directory, name string) (io.ReadCloser, string, error) {
		return b.OpenRead(directory, name)
	})
}

func (b *Instance) scanConfigFrom(ctx context.Context, open func(directory, name string) (io.ReadCloser, string, error)) (*configScan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scan := &configScan{
		instance:  b,
		open:      open,
		directory: b.cfg.WorkDir,
		active:    make(map[string]bool),
		remaining: configReadLimit,
		files:     make(map[string]*configFile),
	}
	if err := scan.pushFile(b.cfg.MainConfig, 0); err != nil {
		return nil, err
	}
	stmts, _, err := scan.readBody(ctx, configScope{kind: topLevel}, configPosition{}, 0)
	if err != nil {
		return nil, err
	}
	scan.statements = stmts

	path, err := b.read.resolve(b.cfg.WorkDir, scan.directory)
	if err == nil && !path.info.IsDir() {
		err = errPathType
	}
	if err != nil {
		return nil, &ConfigError{Source: scan.files[scan.main].source(0, 0), Directive: "directory", Err: err}
	}
	scan.directory = path.absolute()

	for _, name := range scan.paths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		file := scan.files[name]
		if file.fragment {
			// A physical fragment can have a different brace nesting from the
			// expanded configuration. Keep its exact bytes without parsing it
			// as an independent document.
			file.syntax = &namedconf.File{Nodes: []namedconf.Node{&namedconf.Raw{Text: file.text}}}
			continue
		}
		file.syntax, err = namedconf.Parse([]byte(file.text))
		if err != nil {
			return nil, &ConfigError{Source: file.source(0, 0), Err: errConfigSyntax}
		}
	}
	return scan, nil
}

func (s *configScan) readFile(name string) (*configFile, error) {
	if len(s.inputs) == includeDepth || s.remaining <= 0 {
		return nil, errConfigLimit
	}
	file, path, err := s.open(s.directory, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if s.active[path] {
		return nil, errIncludeCycle
	}

	parsed := s.files[path]
	if parsed == nil {
		data, err := io.ReadAll(io.LimitReader(file, s.remaining+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > s.remaining {
			return nil, errConfigLimit
		}
		parsed = &configFile{path: path, text: string(data), lines: []int{0}}
		for offset, b := range data {
			if b == '\n' {
				parsed.lines = append(parsed.lines, offset+1)
			}
		}
		s.files[path] = parsed
		s.paths = append(s.paths, path)
	}
	s.remaining -= int64(len(parsed.text))
	if s.remaining < 0 {
		return nil, errConfigLimit
	}
	return parsed, nil
}

func (s *configScan) pushFile(name string, include int) error {
	file, err := s.readFile(name)
	if err != nil {
		if include != 0 {
			return &ConfigError{Source: s.includes[include-1].Source, Directive: "include", Err: err}
		}
		return &ConfigError{Source: Source{File: name, Line: 1, Column: 1}, Err: err}
	}
	if include == 0 {
		s.main = file.path
	} else {
		s.includes[include-1].Target = file.path
	}
	s.active[file.path] = true
	s.inputs = append(s.inputs, configInput{file: file, include: include})
	return nil
}

// next returns the next token in BIND's input stream. A non-nil boundary
// describes the enclosing scope when the parser is between statements.
func (s *configScan) next(ctx context.Context, boundary *configScope) (positionedConfigToken, error) {
	for len(s.inputs) > 0 {
		if err := ctx.Err(); err != nil {
			return positionedConfigToken{}, err
		}
		input := &s.inputs[len(s.inputs)-1]
		token, rest, err := nextConfigToken(input.file.text[input.offset:])
		pos := configPosition{file: input.file, offset: input.offset + token.offset, include: input.include}
		if err != nil {
			return positionedConfigToken{}, pos.problem(err)
		}
		if token.kind != 0 {
			input.offset = len(input.file.text) - len(rest)
			switch token.kind {
			case '{':
				input.depth++
			case '}':
				input.depth--
			}
			if input.depth < 0 || input.depth > maxBlockDepth {
				input.file.fragment = true
			}
			return positionedConfigToken{configToken: token, pos: pos}, nil
		}

		if input.depth != 0 || boundary == nil {
			input.file.fragment = true
		}
		if input.include != 0 {
			include := &s.includes[input.include-1]
			include.canAppend = boundary != nil && include.scope == *boundary
		}
		delete(s.active, input.file.path)
		s.inputs = s.inputs[:len(s.inputs)-1]
	}
	return positionedConfigToken{}, nil
}

func (s *configScan) includeFile(stmt configStatement, scope configScope) error {
	name, err := stmt.path()
	if err != nil {
		return stmt.problem(err)
	}
	s.includes = append(s.includes, Include{
		Source: stmt.source(), Name: name, Parent: stmt.start.include,
		scope: scope, resume: stmt.end, argument: stmt.argument,
	})
	return s.pushFile(name, len(s.includes))
}

// textBetween reads a clause's head, tail or opaque parameters. In these
// regions a file may end, but no new include is opened.
func (s *configScan) textBetween(from, to configPosition) string {
	if from.include == to.include {
		return from.file.text[from.offset:to.offset]
	}
	var parts []string
	for from.include != to.include {
		parts = append(parts, from.file.text[from.offset:])
		from = s.includes[from.include-1].resume
	}
	// In particular, a line comment at EOF ends before the caller resumes.
	return strings.Join(append(parts, to.file.text[from.offset:to.offset]), "\n")
}

func (s *configScan) setDirectory(stmt configStatement) error {
	name, err := stmt.path()
	if err != nil {
		return err
	}
	if s.set {
		return syntaxError("directory is declared more than once")
	}
	dir, err := s.instance.read.resolve(s.directory, name)
	if err != nil {
		return err
	}
	if !dir.info.IsDir() {
		return errPathType
	}
	s.directory = dir.absolute()
	s.set = true
	return nil
}

func absoluteBINDPath(directory, name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	// Preserve ".." after a symlink so resolution follows BIND's filesystem walk.
	return strings.TrimSuffix(directory, string(filepath.Separator)) + string(filepath.Separator) + name
}
