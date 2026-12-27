package bind

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

var ErrRRsetField = errors.New("invalid or missing RRset field")

// RRsetFieldError identifies an input without echoing the submitted value.
type RRsetFieldError struct{ Field string }

func (e *RRsetFieldError) Error() string { return fmt.Sprintf("%s: %s", ErrRRsetField, e.Field) }
func (e *RRsetFieldError) Unwrap() error { return ErrRRsetField }

type rrsetFieldKind uint8

const (
	rrName rrsetFieldKind = iota
	rrIPv4
	rrIPv6
	rrUint8
	rrUint16
	rrUint32
	rrHex
	rrTag
	rrText
	rrTextChunks
	rrSvcParams
)

// RRsetInputField describes a field in one record of a typed RRset.
type RRsetInputField struct {
	Name string
	kind rrsetFieldKind
}

func (f RRsetInputField) Numeric() bool {
	return f.kind == rrUint8 || f.kind == rrUint16 || f.kind == rrUint32
}

func (f RRsetInputField) ReadOnly() bool { return f.Name == "serial" }

type RRsetInput struct {
	Type   string
	Fields []RRsetInputField
}

// RRsetInputs lists the built-in form types. Other types use RR syntax.
var RRsetInputs = []RRsetInput{
	{"SOA", []RRsetInputField{{"nameserver", rrName}, {"contact", rrName}, {"serial", rrUint32}, {"refresh", rrUint32}, {"retry", rrUint32}, {"expire", rrUint32}, {"minimum", rrUint32}}},
	{"NS", []RRsetInputField{{"nameserver", rrName}}},
	{"A", []RRsetInputField{{"ipv4", rrIPv4}}},
	{"AAAA", []RRsetInputField{{"ipv6", rrIPv6}}},
	{"CNAME", []RRsetInputField{{"target", rrName}}},
	{"MX", []RRsetInputField{{"preference", rrUint16}, {"exchange", rrName}}},
	{"TXT", []RRsetInputField{{"text", rrTextChunks}}},
	{"PTR", []RRsetInputField{{"target", rrName}}},
	{"SRV", []RRsetInputField{{"priority", rrUint16}, {"weight", rrUint16}, {"port", rrUint16}, {"target", rrName}}},
	{"CAA", []RRsetInputField{{"flags", rrUint8}, {"tag", rrTag}, {"value", rrText}}},
	{"TLSA", []RRsetInputField{{"usage", rrUint8}, {"selector", rrUint8}, {"matching-type", rrUint8}, {"certificate", rrHex}}},
	{"DS", []RRsetInputField{{"key-tag", rrUint16}, {"algorithm", rrUint8}, {"digest-type", rrUint8}, {"digest", rrHex}}},
	{"SVCB", []RRsetInputField{{"priority", rrUint16}, {"target", rrName}, {"parameters", rrSvcParams}}},
	{"HTTPS", []RRsetInputField{{"priority", rrUint16}, {"target", rrName}, {"parameters", rrSvcParams}}},
}

func TypedRRsetInput(typ string) (RRsetInput, bool) {
	for _, input := range RRsetInputs {
		if input.Type == typ {
			return input, true
		}
	}
	return RRsetInput{}, false
}

// Values splits RDATA from a parsed record into the corresponding form fields,
// preserving DNS presentation escapes and quoted TXT segments and parameters.
func (input RRsetInput) Values(data string) []string {
	lexer := masterLexer{text: data}
	stmt, err := lexer.next()
	if err != nil {
		return nil
	}
	values := make([]string, len(input.Fields))
	for i, field := range input.Fields {
		if len(stmt.tokens) <= i {
			break
		}
		span := stmt.tokens[i]
		if field.kind == rrTextChunks || field.kind == rrSvcParams {
			span.end = len(data)
		}
		values[i] = data[span.start:span.end]
	}
	return values
}

// RData formats one record for the existing RRset parser and BIND checker.
func (input RRsetInput) RData(origin string, values []string) (string, error) {
	if len(input.Fields) != len(values) {
		return "", ErrRRsetChange
	}
	parts := make([]string, 0, len(values))
	for i, field := range input.Fields {
		value, ok := field.format(origin, values[i])
		if !ok {
			return "", &RRsetFieldError{Field: field.Name}
		}
		if value != "" {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, " "), nil
}

func (field RRsetInputField) format(origin, input string) (string, bool) {
	value := strings.TrimSpace(input)
	if field.ReadOnly() && value == "" {
		return "0", true // The draft chooses the published serial.
	}
	if value == "" {
		return "", field.kind == rrSvcParams
	}
	switch field.kind {
	case rrName:
		if !rrsetFieldTokens(value, 1, nil) {
			return "", false
		}
		name, err := masterName(value, origin)
		return name, err == nil
	case rrIPv4, rrIPv6:
		addr, err := netip.ParseAddr(value)
		return addr.String(), err == nil && addr.Zone() == "" && addr.Is4() == (field.kind == rrIPv4)
	case rrUint8, rrUint16, rrUint32:
		bits := [...]int{8, 16, 32}[field.kind-rrUint8]
		n, err := strconv.ParseUint(value, 10, bits)
		return strconv.FormatUint(n, 10), err == nil
	case rrHex:
		_, err := hex.DecodeString(value)
		return value, err == nil
	case rrTag:
		return value, !strings.ContainsFunc(value, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		})
	case rrText, rrTextChunks:
		if !strings.HasPrefix(value, quote) {
			return quoteRRsetText(input), true
		}
		limit := 0
		if field.kind == rrText {
			limit = 1
		}
		return value, rrsetFieldTokens(value, limit, func(token string) bool {
			return len(token) >= 2 && token[0] == '"' && token[len(token)-1] == '"' && validDNSEscapes(token[1:len(token)-1])
		})
	case rrSvcParams:
		return value, rrsetFieldTokens(value, 0, nil)
	default:
		return "", false
	}
}

// A field cannot contribute a comment, directive or another record. The
// whole RR parser checks the content of name and SvcParam tokens separately.
func rrsetFieldTokens(value string, count int, accept func(string) bool) bool {
	if strings.ContainsAny(value, "\x00\r\n") {
		return false
	}
	lexer := masterLexer{text: value}
	stmt, err := lexer.next()
	if err != nil || len(stmt.tokens) == 0 || count > 0 && len(stmt.tokens) != count {
		return false
	}
	end := 0
	for _, token := range stmt.tokens {
		if strings.Trim(value[end:token.start], " \t") != "" || accept != nil && !accept(value[token.start:token.end]) {
			return false
		}
		end = token.end
	}
	return strings.Trim(value[end:], " \t") == ""
}

func quoteRRsetText(value string) string {
	var text strings.Builder
	text.WriteByte('"')
	for i := 0; i < len(value); i++ {
		switch char := value[i]; {
		case char == '"' || char == '\\':
			text.WriteByte('\\')
			text.WriteByte(char)
		case char < ' ' || char > '~':
			fmt.Fprintf(&text, `\%03d`, char)
		default:
			text.WriteByte(char)
		}
	}
	text.WriteByte('"')
	return text.String()
}
