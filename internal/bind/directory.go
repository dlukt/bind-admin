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

type configScopeKind uint8

const (
	topLevel configScopeKind = iota
	optionsBlock
	declarationBlock
	otherBlock
)

type configScope struct {
	kind configScopeKind
	view Source // set only in a view's direct body, including its includes
}

type configFile struct {
	path   string
	syntax *namedconf.File
	lines  []int
	size   int64
}

func (f *configFile) source(start, end int) Source {
	line := sort.SearchInts(f.lines, start+1)
	return Source{
		File: f.path, Offset: start, End: end,
		Line: line, Column: start - f.lines[line-1] + 1,
	}
}

type configStatement struct {
	file    *configFile
	node    *namedconf.Stmt
	keyword string
	body    []configStatement
}

func (s configStatement) source() Source {
	head := skipTrivia(s.node.HeadRaw)
	start := s.node.Start() + len(s.node.HeadRaw) - len(head)
	return s.file.source(start, s.node.End())
}

func (s configStatement) problem(err error) error {
	return &ConfigError{Source: s.source(), Directive: s.keyword, Err: err}
}

type configScan struct {
	instance  *Instance
	directory string
	active    map[string]bool
	remaining int64
	set       bool

	main       string
	files      map[string]*configFile
	paths      []string
	includes   []Include
	statements []configStatement
}

func (b *Instance) scanConfig(ctx context.Context) (*configScan, error) {
	scan := &configScan{
		instance:  b,
		directory: b.cfg.WorkDir,
		active:    make(map[string]bool),
		remaining: configReadLimit,
		files:     make(map[string]*configFile),
	}
	stmts, err := scan.file(ctx, b.cfg.MainConfig, configScope{kind: topLevel}, 0)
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
	return scan, nil
}

func (s *configScan) readFile(name string) (*configFile, error) {
	if len(s.active) == includeDepth || s.remaining <= 0 {
		return nil, errConfigLimit
	}
	file, path, err := s.instance.OpenRead(s.directory, name)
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
		parsed, err = parseConfigFile(path, data)
		if err != nil {
			return nil, err
		}
		s.files[path] = parsed
		s.paths = append(s.paths, path)
	}
	s.remaining -= parsed.size
	if s.remaining < 0 {
		return nil, errConfigLimit
	}
	return parsed, nil
}

func parseConfigFile(path string, data []byte) (*configFile, error) {
	file := &configFile{path: path, size: int64(len(data)), lines: []int{0}}
	for offset, b := range data {
		if b == '\n' {
			file.lines = append(file.lines, offset+1)
		}
	}
	if err := file.validateSyntax(string(data)); err != nil {
		return nil, err
	}
	tree, err := namedconf.Parse(data)
	if err != nil {
		return nil, &ConfigError{Source: file.source(0, 0), Err: errConfigSyntax}
	}
	file.syntax = tree
	return file, nil
}

func (s *configScan) file(ctx context.Context, name string, scope configScope, include int) ([]configStatement, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := s.readFile(name)
	if err != nil {
		var diagnostic *ConfigError
		if errors.As(err, &diagnostic) {
			return nil, err
		}
		if include != 0 {
			return nil, &ConfigError{Source: s.includes[include-1].Source, Directive: "include", Err: err}
		}
		return nil, &ConfigError{Source: Source{File: name, Line: 1, Column: 1}, Err: err}
	}
	if include == 0 {
		s.main = file.path
	} else {
		s.includes[include-1].Target = file.path
	}
	s.active[file.path] = true
	defer delete(s.active, file.path)
	return s.walk(ctx, file, file.syntax.Nodes, scope, include)
}

func (s *configScan) walk(ctx context.Context, file *configFile, nodes []namedconf.Node, scope configScope, include int) ([]configStatement, error) {
	var statements []configStatement
	for _, node := range nodes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stmt, ok := node.(*namedconf.Stmt)
		if !ok {
			continue
		}
		current := configStatement{file: file, node: stmt}
		first, _, _ := nextConfigToken(stmt.HeadRaw)
		if first.kind == 'w' {
			current.keyword = strings.ToLower(first.raw)
		}
		if current.isInclude(scope.kind) {
			name, err := current.path()
			if err != nil {
				return nil, current.problem(err)
			}
			s.includes = append(s.includes, Include{Source: current.source(), Name: name, Parent: include, scope: scope})
			nested, err := s.file(ctx, name, scope, len(s.includes))
			if err != nil {
				return nil, err
			}
			statements = append(statements, nested...)
			continue
		}
		if current.keyword == "directory" && scope.kind == optionsBlock {
			if err := s.setDirectory(current); err != nil {
				return nil, current.problem(err)
			}
		}
		if stmt.HasBlock && !isOpaqueBlock(current.keyword) {
			childScope := configScope{kind: otherBlock}
			switch {
			case current.keyword == "options" && scope.kind == topLevel:
				childScope.kind = optionsBlock
			case current.keyword == "view" && scope.kind == topLevel:
				childScope = configScope{kind: declarationBlock, view: current.source()}
			case current.keyword == "zone" && (scope.kind == topLevel || scope.kind == declarationBlock):
				childScope.kind = declarationBlock
			}
			body, err := s.walk(ctx, file, stmt.Body, childScope, include)
			if err != nil {
				return nil, err
			}
			current.body = body
		}
		statements = append(statements, current)
	}
	return statements, nil
}

func (s configStatement) isInclude(scope configScopeKind) bool {
	// A bare or quoted name in an address match list can be an ACL named
	// "include". Included files always have a quoted path argument.
	return s.keyword == "include" && (scope != otherBlock || s.arguments() != "")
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
