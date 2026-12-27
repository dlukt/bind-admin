package bind

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/dlukt/namedzone"
)

var ErrClassicZoneOption = errors.New("invalid or unsupported zone setting")

// ClassicZoneChange carries the small set of directives supported by the
// structured editor. An omitted setting preserves its existing syntax.
type ClassicZoneChange struct {
	Type     namedzone.ZoneType  `json:"type"`
	Settings map[string][]string `json:"settings,omitempty"`
}

func ClassicZoneTypes() []namedzone.ZoneType {
	return []namedzone.ZoneType{
		namedzone.ZoneForward, namedzone.ZoneStub, namedzone.ZoneStaticStub,
		namedzone.ZoneHint, namedzone.ZoneRedirect, namedzone.ZoneMirror,
	}
}

func ClassicZoneDirectives(kind namedzone.ZoneType) []string {
	switch kind {
	case namedzone.ZoneForward:
		return []string{"forward", "forwarders"}
	case namedzone.ZoneStub, namedzone.ZoneRedirect, namedzone.ZoneMirror:
		return []string{"primaries", "file"}
	case namedzone.ZoneStaticStub:
		return []string{"server-addresses", "server-names"}
	case namedzone.ZoneHint:
		return []string{"file"}
	default:
		return nil
	}
}

func ClassicZoneList(name string) bool { return name != "forward" && name != "file" }

func (z Zone) redirectTransfers() bool {
	return z.Type == namedzone.ZoneRedirect && len(z.declared["primaries"]) != 0
}

func (z Zone) mayBeUnloaded() bool {
	switch z.Type {
	case namedzone.ZoneSecondary, namedzone.ZoneStub, namedzone.ZoneMirror:
		return true
	case namedzone.ZoneRedirect:
		return z.redirectTransfers()
	default:
		return false
	}
}

// ClassicDirectiveInputs returns the form representation of a local directive.
// Advanced clauses can be edited in the configuration source editor.
func (i *Inventory) ClassicDirectiveInputs(zone Zone, name string) ([]string, bool) {
	if !slices.Contains(ClassicZoneDirectives(zone.Type), name) {
		return nil, false
	}
	option, err := zone.declared.single(name)
	if err != nil {
		return nil, false
	}
	if option == nil {
		return nil, true
	}
	stmt := option.statement
	if !stmt.hasFileRange() || len(stmt.argumentFiles) != 0 {
		return nil, false
	}
	for _, include := range i.Includes {
		if include.Source.File == stmt.start.file.path &&
			stmt.start.offset <= include.Source.Offset && include.Source.Offset < stmt.end.offset {
			return nil, false
		}
	}
	var values []string
	if ClassicZoneList(name) {
		var ok bool
		values, ok = simpleZoneListInputs(stmt)
		if !ok {
			return nil, false
		}
	} else {
		value, err := stmt.word()
		if err != nil {
			return nil, false
		}
		if name == "forward" {
			value = strings.ToLower(value)
		}
		values = []string{value}
	}
	_, err = classicArgumentTokens(name, values)
	return values, err == nil
}

func classicArgumentTokens(name string, values []string) ([]string, error) {
	if len(values) > secondaryMaxPrimaries || !ClassicZoneList(name) && len(values) > 1 {
		return nil, classicOptionError(name)
	}
	if name == "primaries" {
		primaries, err := parseSecondaryPrimaries(values)
		if err != nil {
			return nil, classicOptionError(name)
		}
		return primaryTokens(primaries), nil
	}
	tokens := make([]string, 0, len(values))
	seen := make(map[string]bool)
	for _, value := range values {
		var token string
		switch name {
		case "file":
			var err error
			token, err = zoneFileToken(value)
			if err != nil {
				return nil, classicOptionError(name)
			}
		case "forward":
			if value != "first" && value != "only" {
				return nil, classicOptionError(name)
			}
			token = value
		case "forwarders", "server-addresses":
			var addr netip.Addr
			var port uint16
			if endpoint, err := netip.ParseAddrPort(value); err == nil && name == "forwarders" {
				addr, port = endpoint.Addr().Unmap(), endpoint.Port()
				if port == 0 {
					return nil, classicOptionError(name)
				}
			} else {
				addr, err = netip.ParseAddr(value)
				if err != nil {
					return nil, classicOptionError(name)
				}
				addr = addr.Unmap()
			}
			if !dnsEndpointIP(addr) || addr.Zone() != "" {
				return nil, classicOptionError(name)
			}
			token = addr.String()
			if port != 0 {
				token += " port " + strconv.Itoa(int(port))
			}
		case "server-names":
			canonical, err := canonicalZoneName(value)
			if err != nil || canonical == "." {
				return nil, classicOptionError(name)
			}
			token = quote + zoneNameInConfig.Replace(canonical) + quote
		default:
			return nil, classicOptionError(name)
		}
		if seen[token] {
			return nil, classicOptionError(name)
		}
		seen[token] = true
		tokens = append(tokens, token)
	}
	return tokens, nil
}

func classicOptionError(name string) error {
	return fmt.Errorf("%w: %s", ErrClassicZoneOption, name)
}
