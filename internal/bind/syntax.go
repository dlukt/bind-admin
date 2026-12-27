package bind

import (
	"context"
	"fmt"
	"strings"
)

// Source locates a configuration statement or parser diagnostic. Offsets and
// columns count bytes. The line and column are one-based, and End is exclusive.
// If a statement's delimiters span file occurrences, End equals Offset and
// Source locates the first token only.
type Source struct {
	File   string
	Offset int
	End    int
	Line   int
	Column int

	argumentFiles []string
}

// ArgumentsAllowed tests grants for any additional files supplying argument
// tokens. The caller checks File separately when granting access to the source.
func (s Source) ArgumentsAllowed(read func(string) bool) bool {
	for _, path := range s.argumentFiles {
		if !read(path) {
			return false
		}
	}
	return true
}

// ConfigError is a positioned diagnostic from reading or interpreting BIND
// configuration. It carries no configuration snippets.
type ConfigError struct {
	Source    Source
	Directive string
	Err       error
}

func (e *ConfigError) Error() string {
	prefix := fmt.Sprintf("%s:%d:%d", e.Source.File, e.Source.Line, e.Source.Column)
	if e.Directive != "" {
		prefix += ": " + e.Directive
	}
	return prefix + ": " + e.Err.Error()
}

func (e *ConfigError) Unwrap() error { return e.Err }

func syntaxError(message string) error {
	return fmt.Errorf("%w: %s", errConfigSyntax, message)
}

const maxBlockDepth = 128

type configScopeKind uint8

const (
	topLevel configScopeKind = iota
	optionsBlock
	declarationBlock
	otherBlock
	trailingBlock
)

type configScope struct {
	kind configScopeKind
	view configPosition // view declaration when reading its direct body
}

type configPosition struct {
	file    *configFile
	offset  int
	include int
}

func (p configPosition) afterDelimiter() configPosition {
	p.offset++
	return p
}

func (p configPosition) problem(err error) error {
	return &ConfigError{Source: p.file.source(p.offset, p.offset), Err: err}
}

type positionedConfigToken struct {
	configToken
	pos configPosition
}

type configOpaqueRange struct {
	start, end configPosition
}

type configStatement struct {
	start, open, close, end configPosition
	argument                configPosition
	keyword                 string
	head, trailing          string
	opaque                  string
	rpzProviderOptions      []configOpaqueRange
	argumentFiles           []string
	body                    []configStatement
}

func (s configStatement) hasBlock() bool {
	return s.open.file != nil
}

func (s configStatement) hasFileRange() bool {
	return s.end.file != nil && s.start.include == s.end.include &&
		(!s.hasBlock() || (s.start.include == s.open.include && s.start.include == s.close.include))
}

func (s configStatement) source() Source {
	end := s.start.offset
	if s.hasFileRange() {
		end = s.end.offset
	}
	source := s.start.file.source(s.start.offset, end)
	source.argumentFiles = s.argumentFiles
	return source
}

func (s configStatement) problem(err error) error {
	return &ConfigError{Source: s.source(), Directive: s.keyword, Err: err}
}

func (s configStatement) childScope(parent configScope) configScope {
	switch {
	case parent.kind == trailingBlock:
		return parent
	case s.keyword == "options" && parent.kind == topLevel:
		return configScope{kind: optionsBlock}
	case s.keyword == "view" && parent.kind == topLevel:
		return configScope{kind: declarationBlock, view: s.start}
	case s.keyword == "zone" && (parent.kind == topLevel || parent.kind == declarationBlock):
		return configScope{kind: declarationBlock}
	default:
		return configScope{kind: otherBlock}
	}
}

// readBody consumes complete statements until the matching brace (or the
// end of the entire input at top level). A physical file can end anywhere.
func (s *configScan) readBody(ctx context.Context, scope configScope, open configPosition, depth int) ([]configStatement, configPosition, error) {
	var body []configStatement
	for {
		token, err := s.next(ctx, &scope)
		if err != nil {
			return nil, configPosition{}, err
		}
		switch token.kind {
		case 0:
			if open.file != nil {
				return nil, configPosition{}, open.problem(syntaxError("unclosed block"))
			}
			return body, configPosition{}, nil
		case '}':
			if open.file == nil {
				return nil, configPosition{}, token.pos.problem(syntaxError("unexpected closing brace"))
			}
			return body, token.pos, nil
		case ';':
			continue
		}

		stmt, err := s.readStatement(ctx, token, scope, depth)
		if err != nil {
			return nil, configPosition{}, err
		}
		if stmt.isInclude(scope.kind) {
			if err := s.includeFile(stmt, scope); err != nil {
				return nil, configPosition{}, err
			}
			continue
		}
		if stmt.keyword == "directory" && scope.kind == optionsBlock {
			if err := s.setDirectory(stmt); err != nil {
				return nil, configPosition{}, stmt.problem(err)
			}
		}
		if scope.kind != trailingBlock {
			body = append(body, stmt)
		}
	}
}

func (s *configScan) readStatement(ctx context.Context, token positionedConfigToken, scope configScope, depth int) (configStatement, error) {
	stmt := configStatement{start: token.pos}
	var trailingWord string
	if token.kind == 'w' {
		stmt.keyword = strings.ToLower(token.raw)
	}
	for {
		switch token.kind {
		case 0, '}':
			return configStatement{}, stmt.start.problem(syntaxError("statement is missing a semicolon"))
		case 'w', '"':
			if stmt.hasBlock() {
				trailingWord = ""
				if token.kind == 'w' {
					trailingWord = strings.ToLower(token.raw)
				}
			}
			if !stmt.hasBlock() && stmt.argument.file == nil && token.pos != stmt.start {
				stmt.argument = token.pos
			}
			if !stmt.hasBlock() && token.pos.file != stmt.start.file {
				paths := stmt.argumentFiles
				if len(paths) == 0 || paths[len(paths)-1] != token.pos.file.path {
					stmt.argumentFiles = append(paths, token.pos.file.path)
				}
			}
		case ';':
			stmt.end = token.pos.afterDelimiter()
			switch {
			case !stmt.hasBlock():
				stmt.head = s.textBetween(stmt.start, token.pos)
			case isOpaqueBlock(stmt.keyword):
				stmt.opaque = s.textBetween(stmt.open, token.pos)
			default:
				stmt.trailing = s.textBetween(stmt.close.afterDelimiter(), token.pos)
			}
			if !stmt.hasFileRange() {
				stmt.start.file.fragment = true
				stmt.end.file.fragment = true
			}
			return stmt, nil
		case '{':
			if depth == maxBlockDepth {
				return configStatement{}, token.pos.problem(syntaxError("blocks are nested too deeply"))
			}
			// Any additional brace groups belong to the statement's trailing
			// text, as they do in the concrete syntax tree.
			firstBlock := !stmt.hasBlock()
			childScope := configScope{kind: trailingBlock}
			if firstBlock {
				stmt.open = token.pos
				stmt.head = s.textBetween(stmt.start, token.pos)
				if stmt.isInclude(scope.kind) {
					return configStatement{}, stmt.problem(syntaxError("expected a quoted file path"))
				}
				childScope = stmt.childScope(scope)
			}
			var body []configStatement
			var close configPosition
			var err error
			providerOptions := !firstBlock && stmt.keyword == responsePolicyDirective && trailingWord == "dnsrps-options"
			if isOpaqueBlock(stmt.keyword) || providerOptions {
				close, err = s.readOpaqueBlock(ctx, token.pos, depth)
			} else {
				body, close, err = s.readBody(ctx, childScope, token.pos, depth+1)
			}
			if err != nil {
				return configStatement{}, err
			}
			if providerOptions {
				stmt.rpzProviderOptions = append(stmt.rpzProviderOptions, configOpaqueRange{token.pos, close.afterDelimiter()})
			}
			trailingWord = ""
			if firstBlock {
				stmt.body, stmt.close = body, close
			}
		}
		var err error
		token, err = s.next(ctx, nil)
		if err != nil {
			return configStatement{}, err
		}
	}
}

func (s *configScan) readOpaqueBlock(ctx context.Context, open configPosition, depth int) (configPosition, error) {
	openings := []configPosition{open}
	for {
		token, err := s.next(ctx, nil)
		if err != nil {
			return configPosition{}, err
		}
		switch token.kind {
		case 0:
			return configPosition{}, openings[len(openings)-1].problem(syntaxError("unclosed block"))
		case '{':
			if depth+len(openings) == maxBlockDepth {
				return configPosition{}, token.pos.problem(syntaxError("blocks are nested too deeply"))
			}
			openings = append(openings, token.pos)
		case '}':
			openings = openings[:len(openings)-1]
			if len(openings) == 0 {
				return token.pos, nil
			}
		}
	}
}

func (s configStatement) isInclude(scope configScopeKind) bool {
	// A bare or quoted name in an address match list can be an ACL named
	// "include". Included files always have a quoted path argument.
	return s.keyword == "include" && scope != trailingBlock && (scope != otherBlock || s.arguments() != "")
}

// BIND hands these brace-delimited parameters to the module that consumes them.
func isOpaqueBlock(keyword string) bool {
	switch keyword {
	case "dyndb", "plugin", "dnsrps-options":
		return true
	default:
		return false
	}
}

type configToken struct {
	kind   byte
	offset int
	raw    string
}

func (t configToken) value() string {
	if t.kind == '"' {
		// ISC's configuration lexer decodes escaped quotes. Other escapes
		// remain available to path handling or the DNS presentation parser.
		return strings.ReplaceAll(t.raw[1:len(t.raw)-1], escapedQuote, quote)
	}
	return t.raw
}

const (
	escapedQuote = "\\\""
	quote        = "\""
)

func nextConfigToken(text string) (configToken, string, error) {
	head := skipTrivia(text)
	token := configToken{offset: len(text) - len(head)}
	if head == "" {
		return token, "", nil
	}
	if strings.HasPrefix(head, "/*") {
		return token, "", syntaxError("unclosed comment")
	}
	size := 1
	switch head[0] {
	case '{', '}', ';':
		token.kind = head[0]
	case '"':
		token.kind = '"'
		for size < len(head) {
			char := head[size]
			size++
			if char == '"' {
				token.raw = head[:size]
				return token, head[size:], nil
			}
			if char == '\\' {
				size++
			}
		}
		return token, "", syntaxError("unclosed quoted string")
	default:
		token.kind = 'w'
		for size < len(head) {
			tail := head[size:]
			if strings.ContainsRune(" \t\r\n\f{};\"#", rune(tail[0])) ||
				strings.HasPrefix(tail, "//") || strings.HasPrefix(tail, "/*") {
				break
			}
			size++
		}
	}
	token.raw = head[:size]
	return token, head[size:], nil
}

func skipTrivia(text string) string {
	for {
		text = strings.TrimLeft(text, " \t\r\n\f")
		switch {
		case strings.HasPrefix(text, "//"), strings.HasPrefix(text, "#"):
			_, text, _ = strings.Cut(text, "\n")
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

func (s configStatement) arguments() string {
	_, args, _ := nextConfigToken(s.head)
	return skipTrivia(args)
}

func (s configStatement) path() (string, error) {
	token, rest, err := nextConfigToken(s.arguments())
	if err != nil || s.hasBlock() || token.kind != '"' || skipTrivia(rest) != "" || !validPath(token.value()) {
		return "", syntaxError("expected a quoted file path")
	}
	return token.value(), nil
}
