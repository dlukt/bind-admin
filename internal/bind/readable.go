package bind

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/dlukt/namedconf"
)

// GrantID is the canonical view/class/name identifier used by read grants.
func (id ZoneID) GrantID() string {
	return url.PathEscape(id.View) + "/" + id.Class + "/" + url.PathEscape(id.Name)
}

// DirectiveSummary describes a statement without exposing its raw contents.
type DirectiveSummary struct {
	Name   string
	Value  string
	Source Source
}

// ConfigurationBlocks reports the known declaration headings in a parsed file.
// Arguments, comments and bodies can contain secrets or ungranted zone data.
func (i *Inventory) ConfigurationBlocks(path string) []DirectiveSummary {
	file := i.files[path]
	if file == nil {
		return nil
	}
	var result []DirectiveSummary
	for _, node := range file.syntax.Nodes {
		stmt, ok := node.(*namedconf.Stmt)
		if !ok {
			continue
		}
		first, _, _ := nextConfigToken(stmt.HeadRaw)
		keyword := strings.ToLower(first.raw)
		switch keyword {
		case "acl", "controls", "dnssec-policy", "key", "logging", "managed-keys",
			"primaries", "server", "statistics-channels", "tls", "trust-anchors":
			source := file.source(stmt.Start()+first.offset, stmt.End())
			result = append(result, DirectiveSummary{Name: keyword, Source: source})
		}
	}
	return result
}

// ReadableOptions projects selected operational directives. An option can
// appear with its name and location even if its value is outside this projection.
func ReadableOptions(options OptionSet) []DirectiveSummary {
	var summaries []DirectiveSummary
	for _, name := range []string{
		"allow-query", "allow-recursion", "allow-transfer", "allow-update",
		"directory", "dnssec-policy", "dnssec-validation", "forward", "forwarders",
		"inline-signing", "listen-on", "listen-on-v6", "notify", "primaries",
		"recursion", "server-addresses", "server-names", "type", "update-policy",
	} {
		for _, option := range options[name] {
			summaries = append(summaries, DirectiveSummary{
				Name: name, Value: readableOptionValue(name, option), Source: option.Source,
			})
		}
	}
	return summaries
}

var readableScalars = map[string][]string{
	"dnssec-policy":     {"default", "insecure", "none"},
	"dnssec-validation": {"yes", "no", "auto", "true", "false", "0", "1"},
	"forward":           {"first", "only"},
	"inline-signing":    {"yes", "no", "true", "false", "0", "1"},
	"notify":            {"yes", "no", "true", "false", "0", "1", "explicit", "primary-only", "master-only"},
	"recursion":         {"yes", "no", "true", "false", "0", "1"},
	"type":              {"primary", "secondary", "master", "slave", "forward", "mirror", "hint", "redirect", "stub", "static-stub"},
}

func readableOptionValue(name string, option Option) string {
	switch name {
	case "allow-query", "allow-recursion", "allow-transfer", "allow-update":
		return readableACL(option.statement)
	default:
		if allowed := readableScalars[name]; allowed != nil {
			if value, err := option.statement.word(); err == nil && slices.Contains(allowed, strings.ToLower(value)) {
				return value
			}
		}
		return ""
	}
}

func readableACL(stmt configStatement) string {
	// Limit the display to literal ACLs in the source file. Expanded includes
	// can introduce data from another file with a different grant.
	if !plainBlock(stmt) || stmt.arguments() != "" || !stmt.hasFileRange() {
		return ""
	}
	body := stmt.start.file.text[stmt.open.offset+1 : stmt.close.offset]
	token, rest, err := nextConfigToken(body)
	if err != nil {
		return ""
	}
	semi, rest, err := nextConfigToken(rest)
	if err != nil || semi.kind != ';' || skipTrivia(rest) != "" {
		return ""
	}
	switch strings.ToLower(token.raw) {
	case "none", "any":
		return "{ " + token.raw + "; }"
	}
	return ""
}

// HasSyntaxProblem distinguishes syntax errors from unreadable files and includes.
func (e *ConfigError) HasSyntaxProblem() bool {
	return errors.Is(e.Err, errConfigSyntax)
}
