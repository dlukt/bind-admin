package bind

import (
	"errors"
	"strings"
)

var (
	errMasterQuote       = errors.New("unclosed quoted string")
	errMasterEscape      = errors.New("incomplete escape")
	errMasterParentheses = errors.New("unmatched record parentheses")
)

type textSpan struct {
	start int
	end   int
}

// masterStatement records only concrete syntax. DNS names and RDATA are
// interpreted separately. Code spans stop at comments so an edit can keep the
// comment bytes even when it replaces or removes a multiline record.
type masterStatement struct {
	tokens        []textSpan
	code          []textSpan
	lineStart     int
	nextLine      int
	comment       bool
	inheritsOwner bool
}

type masterLexer struct {
	text string
	pos  int
}

func (l *masterLexer) next() (masterStatement, error) {
	stmt := masterStatement{lineStart: l.pos}
	code := textSpan{start: -1}
	depth := 0
	flushCode := func() {
		if code.start >= 0 {
			stmt.code = append(stmt.code, code)
			code.start = -1
		}
	}
	for l.pos < len(l.text) {
		start := l.pos
		switch l.text[start] {
		case ' ', '\t', '\r':
			l.pos++
			continue
		case ';':
			stmt.comment = true
			flushCode()
			if end := strings.IndexByte(l.text[start:], '\n'); end >= 0 {
				l.pos += end
			} else {
				l.pos = len(l.text)
			}
			continue
		case '\n':
			l.pos++
			if depth > 0 {
				continue
			}
			if len(stmt.tokens) > 0 {
				flushCode()
				stmt.nextLine = l.pos
				return stmt, nil
			}
			stmt = masterStatement{lineStart: l.pos}
			code.start = -1
			continue
		case '(':
			depth++
			l.pos++
		case ')':
			if depth == 0 {
				return stmt, errMasterParentheses
			}
			depth--
			l.pos++
		default:
			if err := l.word(); err != nil {
				return stmt, err
			}
			if len(stmt.tokens) == 0 {
				first := l.text[stmt.lineStart]
				stmt.inheritsOwner = first == ' ' || first == '\t'
			}
			stmt.tokens = append(stmt.tokens, textSpan{start, l.pos})
		}
		if code.start < 0 {
			code.start = start
		}
		code.end = l.pos
	}
	if depth > 0 {
		return stmt, errMasterParentheses
	}
	flushCode()
	stmt.nextLine = l.pos
	return stmt, nil
}

func (l *masterLexer) word() error {
	quoted := false
	for l.pos < len(l.text) {
		switch l.text[l.pos] {
		case '\\':
			l.pos++
			if l.pos == len(l.text) {
				return errMasterEscape
			}
		case '"':
			quoted = !quoted
		case ' ', '\t', '\r', '\n', ';', '(', ')':
			if !quoted {
				return nil
			}
		}
		l.pos++
	}
	if quoted {
		return errMasterQuote
	}
	return nil
}

func masterWords(text string, tokens []textSpan) []string {
	words := make([]string, len(tokens))
	for i, token := range tokens {
		words[i] = text[token.start:token.end]
	}
	return words
}

// BIND removes the enclosing quotes and an escaped quote in an include
// filename or a $GENERATE operand. Other backslashes reach the consumer.
func masterUnquote(word string) string {
	if len(word) >= 2 && word[0] == '"' && word[len(word)-1] == '"' {
		return strings.ReplaceAll(word[1:len(word)-1], escapedQuote, quote)
	}
	return word
}
