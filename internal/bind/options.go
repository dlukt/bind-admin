package bind

import (
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/dlukt/namedconf"
	"github.com/dlukt/namedzone"
)

// OptionSet indexes configured directives by name. Repeated directives retain
// their order. A zone uses configured values from the nearest applicable scope
// among zone, view and global options. BIND supplies its defaults for unset
// values. The underlying syntax is available through Inventory.Syntax.
type OptionSet map[string][]Option

// Option carries the origin of a configured value. Its arguments can contain
// secrets and are exposed only to callers that ask for them explicitly.
type Option struct {
	Source    Source
	statement configStatement
}

// Arguments returns the directive's argument text with nested includes
// expanded. Use the source tree to retrieve the original, unexpanded bytes.
func (o Option) Arguments() string {
	return optionArguments(o.statement, false)
}

func collectOptions(statements []configStatement) OptionSet {
	options := make(OptionSet)
	for _, stmt := range statements {
		name := stmt.keyword
		switch name {
		case "", "zone":
			continue
		case "masters":
			name = "primaries"
		}
		options[name] = append(options[name], Option{Source: stmt.source(), statement: stmt})
	}
	return options
}

func (o OptionSet) single(name string) (*Option, error) {
	values := o[name]
	switch len(values) {
	case 0:
		return nil, nil
	case 1:
		return &values[0], nil
	default:
		return nil, values[1].statement.problem(syntaxError("option is declared more than once"))
	}
}

func overlayOptions(defaults, overrides OptionSet) OptionSet {
	options := make(OptionSet, len(defaults)+len(overrides))
	maps.Copy(options, defaults)
	maps.Copy(options, overrides)
	return options
}

func typedConfig(block string, options OptionSet, names string) (*namedzone.Config, error) {
	// namedzone's clause readers expect the argument text in HeadRaw. Project
	// copies so the original files keep their positions and spelling.
	var body []namedconf.Node
	for name := range strings.FieldsSeq(names) {
		for _, option := range options[name] {
			node := *option.statement.node
			node.Keyword = name
			node.HeadRaw = optionArguments(option.statement, true)
			switch name {
			case "type", "forward":
				token, _, _ := nextConfigToken(node.HeadRaw)
				node.HeadRaw = strings.ToLower(token.value())
			case "recursion":
				token, _, _ := nextConfigToken(node.HeadRaw)
				switch strings.ToLower(token.value()) {
				case "true", "1":
					node.HeadRaw = "yes"
				case "false", "0":
					node.HeadRaw = "no"
				default:
					node.HeadRaw = token.value()
				}
			}
			body = append(body, &node)
		}
	}
	root := namedconf.NewBlockStmt(block, body)
	return namedzone.FromFile(&namedconf.File{Nodes: []namedconf.Node{root}})
}

func optionArguments(stmt configStatement, normalized bool) string {
	var out strings.Builder
	writeOption(&out, stmt, stmt.arguments(), normalized)
	return strings.TrimSpace(out.String())
}

func writeOption(out *strings.Builder, stmt configStatement, head string, normalized bool) {
	if normalized {
		writeConfigTokens(out, head)
	} else {
		out.WriteString(head)
	}
	if stmt.node.HasBlock {
		if isOpaqueBlock(stmt.keyword) {
			out.WriteString(strings.TrimSuffix(stmt.node.RawText[len(stmt.node.HeadRaw):], ";"))
			return
		}
		out.WriteString(" { ")
		for _, child := range stmt.body {
			writeOption(out, child, skipTrivia(child.node.HeadRaw), normalized)
			out.WriteString("; ")
		}
		out.WriteByte('}')
		if trailing := skipTrivia(stmt.node.TrailingAfterR); trailing != "" {
			out.WriteByte(' ')
			out.WriteString(trailing)
		}
	}
}

func writeConfigTokens(out *strings.Builder, text string) {
	for {
		token, rest, err := nextConfigToken(text)
		if err != nil || token.kind == 0 {
			return
		}
		out.WriteString(token.raw)
		if rest != "" {
			out.WriteByte(' ')
		}
		text = rest
	}
}

func (o OptionSet) endpoints(name string) ([]namedzone.RemoteServerItem, string) {
	values := o[name]
	if len(values) == 0 {
		return nil, ""
	}
	stmt := values[len(values)-1].statement
	if !stmt.node.HasBlock {
		ref, _, _ := nextConfigToken(stmt.arguments())
		return nil, ref.value()
	}
	defaults := endpointOptions(stmt.arguments())
	var result []namedzone.RemoteServerItem
	for _, child := range stmt.body {
		address, rest, err := nextConfigToken(child.node.HeadRaw)
		if err != nil || !address.isWord() {
			continue
		}
		entry := endpointOptions(rest)
		entry.Address = address.value()
		// A referenced server list may have its own defaults. Keep the
		// reference and apply this list's defaults to literal endpoints.
		if _, err := netip.ParseAddr(entry.Address); err == nil {
			if entry.Port == nil {
				entry.Port = defaults.Port
			}
			if entry.TLS == "" {
				entry.TLS = defaults.TLS
			}
		}
		result = append(result, entry)
	}
	return result, ""
}

func endpointOptions(text string) namedzone.RemoteServerItem {
	var entry namedzone.RemoteServerItem
	for {
		key, rest, err := nextConfigToken(text)
		if err != nil || key.kind != 'w' {
			return entry
		}
		value, rest, err := nextConfigToken(rest)
		if err != nil || !value.isWord() {
			return entry
		}
		switch strings.ToLower(key.raw) {
		case "port":
			if number, err := strconv.ParseUint(value.value(), 10, 16); err == nil && number > 0 {
				port := int(number)
				entry.Port = &port
			}
		case "tls":
			entry.TLS = value.value()
		case "key":
			entry.Key = value.value()
		}
		text = rest
	}
}

type zoneDefaultGroup struct {
	types []namedzone.ZoneType
	names string
}

// Directives with defaults in options or view and zone-level settings in BIND
// 9.20. Forwarders on a zone configure a separate policy from the view.
var zoneDefaults = []zoneDefaultGroup{
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneMirror, namedzone.ZoneRedirect, namedzone.ZoneStaticStub, namedzone.ZoneStub},
		"allow-query allow-query-on max-records max-records-per-type max-types-per-name zone-statistics",
	},
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneMirror, namedzone.ZoneRedirect, namedzone.ZoneStub},
		"masterfile-format masterfile-style",
	},
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneMirror},
		"allow-transfer also-notify ixfr-from-differences max-ixfr-ratio max-journal-size max-transfer-idle-out max-transfer-time-out notify notify-defer notify-delay notify-source notify-source-v6 zero-no-soa-ttl",
	},
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneStub},
		"dialup",
	},
	{
		[]namedzone.ZoneType{namedzone.ZoneSecondary, namedzone.ZoneMirror, namedzone.ZoneStub},
		"max-refresh-time max-retry-time max-transfer-idle-in max-transfer-time-in min-refresh-time min-retry-time min-transfer-rate-in multi-master transfer-source transfer-source-v6",
	},
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary, namedzone.ZoneSecondary},
		"dnskey-sig-validity dnssec-dnskey-kskonly dnssec-loadkeys-interval dnssec-policy dnssec-update-mode key-directory notify-to-soa nsec3-test-zone parental-source parental-source-v6 sig-signing-nodes sig-signing-signatures sig-signing-type sig-validity-interval update-check-ksk",
	},
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary, namedzone.ZoneRedirect},
		"max-zone-ttl",
	},
	{
		[]namedzone.ZoneType{namedzone.ZoneSecondary, namedzone.ZoneMirror},
		"allow-notify allow-update-forwarding request-expire request-ixfr try-tcp-refresh",
	},
	{
		[]namedzone.ZoneType{namedzone.ZonePrimary},
		"allow-update check-dup-records check-integrity check-mx check-mx-cname check-sibling check-spf check-srv-cname check-svcb check-wildcard dnssec-secure-to-insecure serial-update-method",
	},
}

func zoneOptions(kind namedzone.ZoneType, global, view, declared OptionSet) OptionSet {
	options := make(OptionSet)
	for _, group := range zoneDefaults {
		if !slices.Contains(group.types, kind) {
			continue
		}
		for name := range strings.FieldsSeq(group.names) {
			if values := view[name]; len(values) > 0 {
				options[name] = values
			}
		}
	}
	if names := zoneCheckNames(kind, view, global); len(names) > 0 {
		options["check-names"] = names
	}
	if kind == namedzone.ZoneMirror {
		delete(options, "allow-transfer") // Mirror transfers require an explicit zone setting.
	}
	maps.Copy(options, declared)
	return options
}

func zoneCheckNames(kind namedzone.ZoneType, scopes ...OptionSet) []Option {
	switch kind {
	case namedzone.ZonePrimary:
	case namedzone.ZoneSecondary, namedzone.ZoneMirror:
		kind = namedzone.ZoneSecondary
	default:
		return nil
	}
	for _, scope := range scopes {
		for _, directive := range scope["check-names"] {
			first, _, _ := nextConfigToken(directive.statement.arguments())
			check := strings.ToLower(first.value())
			switch check {
			case "master":
				check = "primary"
			case "slave":
				check = "secondary"
			}
			if check == string(kind) {
				return []Option{directive}
			}
		}
	}
	return nil
}
