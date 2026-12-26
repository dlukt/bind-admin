package appconfig

import (
	"regexp"
	"strings"
)

var serviceUnit = regexp.MustCompile(`^([[:alnum:]_.:@-]|\\x[0-9a-f]{2})+\.service$`)

// ValidServiceUnit checks a literal systemd service name, including instance names.
func ValidServiceUnit(unit string) bool {
	return len(unit) <= 255 && !strings.HasPrefix(unit, "-") && serviceUnit.MatchString(unit)
}
