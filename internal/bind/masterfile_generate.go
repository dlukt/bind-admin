package bind

import (
	"context"
	"math"
	"strconv"
	"strings"
)

// Expand $GENERATE here so the generated records use the same origin,
// class and TTL state as ordinary records and refer to the directive's span.
func (s *masterScanner) generate(ctx context.Context, state masterContext, at Source, stmt masterStatement, words []string) error {
	if len(words) < 4 {
		return masterSyntax("$GENERATE requires a range, owner, type and RDATA")
	}
	start, stop, step, ok := generateRange(words[0])
	if !ok {
		return masterSyntax("invalid $GENERATE range")
	}
	if (stop-start)/step+1 > int64(masterRecordLimit-len(s.master.records)) {
		return ErrMasterLimit
	}
	h, err := readMasterHeader(words[2:], s.class)
	if err != nil {
		return err
	}
	if len(words) != h.rdataAt+3 {
		return masterSyntax("$GENERATE requires a single RDATA operand")
	}
	ownerTemplate := masterUnquote(words[1])
	rdataTemplate := masterUnquote(words[len(words)-1])
	for value := start; value <= stop; value += step {
		if err := ctx.Err(); err != nil {
			return err
		}
		name, err := expandGenerate(ownerTemplate, value)
		if err != nil {
			return err
		}
		owner, err := masterName(name, state.origin)
		if err != nil {
			return err
		}
		data, err := expandGenerate(rdataTemplate, value)
		if err != nil {
			return err
		}
		s.remaining -= int64(len(owner) + len(data))
		if s.remaining < 0 {
			return ErrMasterLimit
		}
		if err := s.addRecord(state, at, stmt, owner, h, data, true); err != nil {
			return err
		}
	}
	return nil
}

func generateRange(spec string) (start, stop, step int64, ok bool) {
	pair, stepText, hasStep := strings.Cut(spec, "/")
	from, to, hasStop := strings.Cut(pair, "-")
	if !hasStop {
		return 0, 0, 0, false
	}
	start, firstErr := strconv.ParseInt(from, 10, 32)
	stop, lastErr := strconv.ParseInt(to, 10, 32)
	if firstErr != nil || lastErr != nil || start < 0 || stop < start {
		return 0, 0, 0, false
	}
	step = 1
	if hasStep {
		var err error
		step, err = strconv.ParseInt(stepText, 10, 32)
		if err != nil || step <= 0 {
			return 0, 0, 0, false
		}
	}
	return start, stop, step, true
}

func expandGenerate(template string, value int64) (string, error) {
	var out strings.Builder
	for len(template) > 0 {
		switch {
		case strings.HasPrefix(template, "\\$"), strings.HasPrefix(template, "$$"):
			out.WriteByte('$')
			template = template[2:]
		case strings.HasPrefix(template, "\\\\"):
			out.WriteString(template[:2])
			template = template[2:]
		case strings.HasPrefix(template, "${"):
			spec, rest, ok := strings.Cut(template[2:], "}")
			if !ok {
				return "", masterSyntax("unclosed $GENERATE modifier")
			}
			digits, ok := generateDigits(value, spec)
			if !ok {
				return "", masterSyntax("invalid $GENERATE modifier")
			}
			out.WriteString(digits)
			template = rest
		case template[0] == '$':
			out.WriteString(strconv.FormatInt(value, 10))
			template = template[1:]
		default:
			out.WriteByte(template[0])
			template = template[1:]
		}
	}
	return out.String(), nil
}

func generateDigits(value int64, spec string) (string, bool) {
	fields := strings.SplitN(spec, ",", 4)
	if len(fields) > 3 {
		return "", false
	}
	offset, err := strconv.ParseInt(fields[0], 10, 32)
	number := value + offset
	if err != nil || number < math.MinInt32 || number > math.MaxInt32 {
		return "", false
	}
	width := 0
	if len(fields) > 1 {
		w, err := strconv.ParseUint(fields[1], 10, 8)
		if err != nil {
			return "", false
		}
		width = int(w)
	}
	format := "d"
	if len(fields) == 3 {
		format = fields[2]
	}
	radix := 10
	switch format {
	case "d":
	case "o":
		radix = 8
	case "x", "X", "n", "N":
		radix = 16
	default:
		return "", false
	}
	var digits string
	if format == "d" {
		digits = strconv.FormatInt(number, 10)
	} else {
		digits = strconv.FormatUint(uint64(uint32(number)), radix)
	}
	if format == "X" || format == "N" {
		digits = strings.ToUpper(digits)
	}
	if format != "n" && format != "N" {
		padding := strings.Repeat("0", max(0, width-len(digits)))
		if digits[0] == '-' {
			return "-" + padding + digits[1:], true
		}
		return padding + digits, true
	}

	// Nibble labels run from least to most significant. The field width
	// counts separating dots as well as the hexadecimal digits.
	digits = strings.Repeat("0", max(0, (width+1)/2-len(digits))) + digits
	var reversed strings.Builder
	for i := len(digits) - 1; i >= 0; i-- {
		if i < len(digits)-1 {
			reversed.WriteByte('.')
		}
		reversed.WriteByte(digits[i])
	}
	if reversed.Len() < width {
		reversed.WriteByte('.')
	}
	return reversed.String(), true
}
