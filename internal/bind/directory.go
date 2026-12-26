package bind

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/dlukt/namedconf"
)

var (
	errConfigSyntax = errors.New("invalid include or directory directive")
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
	scan := directoryScan{
		instance:  b,
		directory: b.cfg.WorkDir,
		active:    make(map[string]bool),
		remaining: configReadLimit,
	}
	if err := scan.file(ctx, b.cfg.MainConfig, topLevel); err != nil {
		return "", err
	}
	path, err := b.read.resolve(b.cfg.WorkDir, scan.directory)
	if err != nil {
		return "", err
	}
	if !path.info.IsDir() {
		return "", errPathType
	}
	return path.absolute(), nil
}

type configScope uint8

const (
	topLevel configScope = iota
	optionsBlock
	otherBlock
)

type directoryScan struct {
	instance  *Instance
	directory string
	active    map[string]bool
	remaining int64
	set       bool
}

func (s *directoryScan) file(ctx context.Context, name string, scope configScope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(s.active) == includeDepth || s.remaining <= 0 {
		return errConfigLimit
	}
	file, path, err := s.instance.OpenRead(s.directory, name)
	if err != nil {
		return err
	}
	defer file.Close()
	if s.active[path] {
		return errIncludeCycle
	}
	s.active[path] = true
	defer delete(s.active, path)

	data, err := io.ReadAll(io.LimitReader(file, s.remaining+1))
	if err != nil {
		return err
	}
	s.remaining -= int64(len(data))
	if s.remaining < 0 {
		return errConfigLimit
	}
	parsed, err := namedconf.Parse(data)
	if err != nil {
		return errConfigSyntax
	}
	return s.statements(ctx, parsed.Nodes, scope, path, data)
}

func (s *directoryScan) statements(ctx context.Context, nodes []namedconf.Node, scope configScope, path string, data []byte) error {
	for _, node := range nodes {
		stmt, ok := node.(*namedconf.Stmt)
		if !ok {
			continue
		}
		switch {
		case stmt.Keyword == "include":
			name, err := directivePath(stmt)
			if err == nil {
				err = s.file(ctx, name, scope)
			}
			if err != nil {
				return directiveError(path, data, stmt, err)
			}
		case stmt.Keyword == "directory" && scope == optionsBlock:
			if err := s.setDirectory(stmt); err != nil {
				return directiveError(path, data, stmt, err)
			}
		case stmt.HasBlock:
			childScope := otherBlock
			if stmt.Keyword == "options" && scope == topLevel {
				childScope = optionsBlock
			}
			if err := s.statements(ctx, stmt.Body, childScope, path, data); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *directoryScan) setDirectory(stmt *namedconf.Stmt) error {
	name, err := directivePath(stmt)
	if err != nil || s.set {
		return errConfigSyntax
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

func directiveError(path string, data []byte, stmt *namedconf.Stmt, err error) error {
	line := 1 + bytes.Count(data[:stmt.Start()], []byte("\n"))
	head := skipTrivia(stmt.HeadRaw)
	line += strings.Count(stmt.HeadRaw[:len(stmt.HeadRaw)-len(head)], "\n")
	return fmt.Errorf("%s:%d: %s: %w", path, line, stmt.Keyword, err)
}

func directivePath(stmt *namedconf.Stmt) (string, error) {
	head := skipTrivia(stmt.HeadRaw)
	if stmt.HasBlock || len(head) < len(stmt.Keyword) {
		return "", errConfigSyntax
	}
	arg := skipTrivia(head[len(stmt.Keyword):])
	if !strings.HasPrefix(arg, `"`) {
		return "", errConfigSyntax
	}

	var name strings.Builder
	for i := 1; i < len(arg); i++ {
		switch arg[i] {
		case '"':
			if skipTrivia(arg[i+1:]) != "" || !validPath(name.String()) {
				return "", errConfigSyntax
			}
			return name.String(), nil
		case '\\':
			i++
			if i == len(arg) {
				return "", errConfigSyntax
			}
		}
		name.WriteByte(arg[i])
	}
	return "", errConfigSyntax
}

func skipTrivia(text string) string {
	for {
		text = strings.TrimLeft(text, " \t\r\n\f")
		switch {
		case strings.HasPrefix(text, "//"), strings.HasPrefix(text, "#"):
			_, after, _ := strings.Cut(text, "\n")
			text = after
		case strings.HasPrefix(text, "/*"):
			_, after, ok := strings.Cut(text[2:], "*/")
			if !ok {
				return text
			}
			text = after
		default:
			return text
		}
	}
}
