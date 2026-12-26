package bind

import (
	"fmt"
	"strings"
)

// Source locates a configuration statement or parser diagnostic. Offsets and
// columns count bytes. The line and column are one-based, and End is exclusive.
type Source struct {
	File   string
	Offset int
	End    int
	Line   int
	Column int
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

func (f *configFile) validateSyntax(text string) error {
	// namedconf intentionally preserves incomplete input as raw text. Check the
	// statement delimiters before using its tree as a complete inventory.
	type block struct {
		open    int
		pending int
		keyword string
		opaque  bool
	}
	blocks := []block{{pending: -1}}
	last := &blocks[0]
	problem := func(offset int, err error) error {
		return &ConfigError{Source: f.source(offset, offset), Err: err}
	}
	for len(text) > 0 {
		token, rest, err := nextConfigToken(text)
		offset := int(f.size) - len(text) + token.offset
		if err != nil {
			return problem(offset, err)
		}
		switch token.kind {
		case 0:
			text = rest
			continue
		case ';':
			last.pending = -1
		case '}':
			if len(blocks) == 1 {
				return problem(offset, syntaxError("unexpected closing brace"))
			}
			if !last.opaque && last.pending != -1 {
				return problem(last.pending, syntaxError("statement is missing a semicolon"))
			}
			blocks = blocks[:len(blocks)-1]
			last = &blocks[len(blocks)-1]
		default:
			if last.pending == -1 {
				last.pending = offset
				last.keyword = token.raw
			}
			if token.kind == '{' {
				const maxBlockDepth = 128
				if len(blocks) > maxBlockDepth {
					return problem(offset, syntaxError("blocks are nested too deeply"))
				}
				opaque := last.opaque || isOpaqueBlock(strings.ToLower(last.keyword))
				blocks = append(blocks, block{open: offset, pending: -1, opaque: opaque})
				last = &blocks[len(blocks)-1]
			}
		}
		text = rest
	}
	if len(blocks) > 1 {
		return problem(last.open, syntaxError("unclosed block"))
	}
	if last.pending != -1 {
		return problem(last.pending, syntaxError("statement is missing a semicolon"))
	}
	return nil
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
	_, args, _ := nextConfigToken(s.node.HeadRaw)
	return skipTrivia(args)
}

func (s configStatement) path() (string, error) {
	token, rest, err := nextConfigToken(s.arguments())
	if err != nil || s.node.HasBlock || token.kind != '"' || skipTrivia(rest) != "" || !validPath(token.value()) {
		return "", syntaxError("expected a quoted file path")
	}
	return token.value(), nil
}
