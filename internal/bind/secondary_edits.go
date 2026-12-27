package bind

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/dlukt/namedzone"
)

var (
	ErrSecondaryPrimaries = errors.New("invalid or unsupported secondary primary servers")
	ErrSecondaryFile      = errors.New("invalid secondary transfer file")
)

// SecondaryOptions describes the fields in the secondary zone form. On an
// edit, an omitted field preserves the corresponding configured directive.
// An empty File removes the file directive and leaves the old copy on disk.
type SecondaryOptions struct {
	Primaries []string `json:"primaries,omitempty"`
	File      *string  `json:"file,omitempty"`
}

const secondaryMaxPrimaries = 64

var secondaryPrimaryList = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)

type secondaryPrimary struct {
	address netip.Addr
	port    uint16
	list    string
}

func parseSecondaryPrimaries(values []string) ([]secondaryPrimary, error) {
	if len(values) > secondaryMaxPrimaries {
		return nil, ErrSecondaryPrimaries
	}
	var primaries []secondaryPrimary
	seen := make(map[secondaryPrimary]bool)
	for _, value := range values {
		var primary secondaryPrimary
		if endpoint, err := netip.ParseAddrPort(value); err == nil {
			primary.address, primary.port = endpoint.Addr().Unmap(), endpoint.Port()
			if primary.port == 0 {
				return nil, ErrSecondaryPrimaries
			}
		} else if addr, err := netip.ParseAddr(value); err == nil {
			primary.address = addr.Unmap()
		} else if secondaryPrimaryList.MatchString(value) {
			primary.list = value
		} else {
			return nil, ErrSecondaryPrimaries
		}
		if primary.address.IsValid() && (!dnsEndpointIP(primary.address) || primary.address.Zone() != "") || seen[primary] {
			return nil, ErrSecondaryPrimaries
		}
		seen[primary] = true
		primaries = append(primaries, primary)
	}
	return primaries, nil
}

func (p secondaryPrimary) config() string {
	if p.list != "" {
		return quote + p.list + quote
	}
	if p.port != 0 {
		return p.address.String() + " port " + strconv.Itoa(int(p.port))
	}
	return p.address.String()
}

func secondaryPrimariesText(primaries []secondaryPrimary) string {
	var result strings.Builder
	result.WriteString("{ ")
	for _, primary := range primaries {
		result.WriteString(primary.config())
		result.WriteString("; ")
	}
	result.WriteString("}")
	return result.String()
}

// SecondaryPrimaryInputs returns the form representation of a simple list.
// Includes, keys, TLS, per-list defaults and other clauses stay in the
// existing configuration when the form edits another field.
func (zone Zone) SecondaryPrimaryInputs() ([]string, bool) {
	option, err := zone.EffectiveOptions.single("primaries")
	if err != nil || option == nil {
		return nil, false
	}
	values, ok := simpleZoneListInputs(option.statement)
	primaries, err := parseSecondaryPrimaries(values)
	return values, ok && err == nil && len(primaries) > 0
}

func simpleZoneListInputs(stmt configStatement) ([]string, bool) {
	if !plainBlock(stmt) || stmt.arguments() != "" || !stmt.hasFileRange() || len(stmt.argumentFiles) != 0 {
		return nil, false
	}
	values := make([]string, 0, len(stmt.body))
	for _, child := range stmt.body {
		token, rest, err := nextConfigToken(child.head)
		if err != nil || !token.isWord() || child.hasBlock() || !child.hasFileRange() ||
			child.start.include != stmt.start.include || len(child.argumentFiles) != 0 {
			return nil, false
		}
		value := token.value()
		if skipTrivia(rest) != "" {
			port, args, err := nextConfigToken(rest)
			number, tail, numberErr := nextConfigToken(args)
			ip, ipErr := netip.ParseAddr(value)
			n, parseErr := strconv.ParseUint(number.value(), 10, 16)
			if err != nil || !strings.EqualFold(port.raw, "port") || numberErr != nil || skipTrivia(tail) != "" ||
				ipErr != nil || parseErr != nil || n == 0 {
				return nil, false
			}
			value = netip.AddrPortFrom(ip, uint16(n)).String()
		}
		values = append(values, value)
	}
	return values, true
}

func (d *draftBuilder) planSecondary(ctx context.Context, plan *draftZonePlan) error {
	primaries, err := parseSecondaryPrimaries(plan.Secondary.Primaries)
	if err != nil {
		return err
	}
	if plan.Declaration == DraftCreateSecondary {
		file, offset, indent, err := d.instance.zoneAdditionSite(d.inventory, ZoneDeclarationTarget{
			ID: plan.Zone, ConfigPath: plan.ConfigPath,
		}, namedzone.ZoneSecondary)
		if err != nil {
			return err
		}
		directives := []string{"type secondary;", "primaries " + secondaryPrimariesText(primaries) + ";"}
		if plan.Secondary.File != nil && *plan.Secondary.File != "" {
			token, err := d.newSecondaryFile(ctx, *plan.Secondary.File)
			if err != nil {
				return err
			}
			directives = append(directives, "file "+token+";")
		}
		before := file.syntax.Bytes()
		text := zoneDeclarationText(plan.Zone, before, offset, indent, directives)
		d.addConfigEdit(zoneConfigEdit(file.path, before, offset, offset, text))
		plan.hasChange = true
		return nil
	}
	for _, zone := range d.inventory.FindZones(plan.Zone) {
		if zone.Type == namedzone.ZoneSecondary {
			return d.editSecondary(ctx, plan, zone, primaries)
		}
	}
	return ErrZoneNotFound
}

func (d *draftBuilder) editSecondary(ctx context.Context, plan *draftZonePlan, zone Zone, primaries []secondaryPrimary) error {
	if len(primaries) != 0 {
		current, editable := zone.SecondaryPrimaryInputs()
		if !editable {
			return ErrSecondaryPrimaries
		}
		before, err := parseSecondaryPrimaries(current)
		if err != nil {
			return err
		}
		if !slices.Equal(before, primaries) {
			stmt := zone.EffectiveOptions["primaries"][0].statement
			if err := d.replaceZoneList(stmt, primaryTokens(before), primaryTokens(primaries)); err != nil {
				return err
			}
			plan.hasChange = true
		}
	}
	if plan.Secondary.File == nil || *plan.Secondary.File == zone.File {
		return nil
	}
	path := *plan.Secondary.File
	var token string
	if path != "" {
		var err error
		token, err = d.newSecondaryFile(ctx, path)
		if err != nil {
			return err
		}
	}
	if zone.MasterFile != nil {
		stmt := zone.EffectiveOptions["file"][0].statement
		if !stmt.hasFileRange() || stmt.argument.file != stmt.start.file || stmt.argument.include != stmt.start.include {
			return ErrZoneEditTarget
		}
		if token == "" {
			if err := d.replaceSecondaryClause(stmt.start, stmt.end.offset, ""); err != nil {
				return err
			}
		} else {
			source := stmt.argument
			oldToken, _, err := nextConfigToken(source.file.text[source.offset:])
			if err != nil || !oldToken.isWord() {
				return ErrZoneEditTarget
			}
			if err := d.replaceSecondaryClause(source, source.offset+len(oldToken.raw), token); err != nil {
				return err
			}
		}
	} else {
		closing := zone.close
		before := []byte(closing.file.text)
		offset, indent := blockInsertion(before, closing.offset)
		closing.offset = offset
		text := indent + "file " + token + ";" + configNewline(before)
		if offset > 0 && before[offset-1] != '\n' {
			text = configNewline(before) + text
		}
		if err := d.replaceSecondaryClause(closing, offset, text); err != nil {
			return err
		}
	}
	plan.hasChange = true
	return nil
}

func primaryTokens(primaries []secondaryPrimary) []string {
	tokens := make([]string, 0, len(primaries))
	for _, primary := range primaries {
		tokens = append(tokens, primary.config())
	}
	return tokens
}

func (d *draftBuilder) replaceZoneList(stmt configStatement, before, after []string) error {
	file, _, err := d.instance.zoneEditSource(d.inventory, stmt.start.file.path)
	if err != nil {
		return err
	}
	replace := func(start, end int, text string) {
		d.addConfigReplacement(file.path, file.text, masterReplacement{textSpan: textSpan{start, end}, text: text})
	}
	for i, child := range stmt.body {
		if i < len(after) && before[i] == after[i] {
			continue
		}
		replacement := ""
		if i < len(after) {
			replacement = after[i]
		} else {
			replace(child.end.offset-1, child.end.offset, "")
		}
		// The first token carries the replacement endpoint. Remove old
		// operands independently so comments and whitespace survive each edit.
		offset := child.start.offset
		for text := child.head; skipTrivia(text) != ""; {
			token, rest, err := nextConfigToken(text)
			if err != nil || !token.isWord() {
				return ErrZoneEditTarget
			}
			start := offset + token.offset
			replace(start, start+len(token.raw), replacement)
			replacement = ""
			offset += len(text) - len(rest)
			text = rest
		}
	}
	if len(after) > len(before) {
		source := []byte(file.text)
		offset, indent := blockInsertion(source, stmt.close.offset)
		newline := configNewline(source)
		var added strings.Builder
		if offset > 0 && source[offset-1] != '\n' {
			added.WriteString(newline)
		}
		for _, entry := range after[len(before):] {
			added.WriteString(indent + entry + ";" + newline)
		}
		replace(offset, offset, added.String())
	}
	return nil
}

func (d *draftBuilder) replaceSecondaryClause(start configPosition, end int, replacement string) error {
	file, _, err := d.instance.zoneEditSource(d.inventory, start.file.path)
	if err != nil {
		return err
	}
	d.addConfigEdit(zoneConfigEdit(file.path, file.syntax.Bytes(), start.offset, end, replacement))
	return nil
}

func (d *draftBuilder) newSecondaryFile(ctx context.Context, name string) (string, error) {
	path, err := d.instance.additionMasterFile(ctx, d.inventory, name, true)
	if err != nil {
		return "", errors.Join(ErrSecondaryFile, err)
	}
	// BIND can create both files as soon as the zone transfers. Guard
	// their absence before installing the configuration.
	for _, name := range []string{path, path + ".jnl"} {
		resolved, err := d.instance.additionMasterFile(ctx, d.inventory, name, true)
		if err != nil || resolved != name {
			return "", errors.Join(ErrSecondaryFile, err)
		}
		for _, zone := range d.inventory.Zones {
			journal := zone.MasterFile != nil && zone.MasterFile.Path+".jnl" == name
			if values := zone.EffectiveOptions["journal"]; len(values) == 1 {
				journalPath, err := values[0].statement.path()
				if err == nil {
					journal = absoluteBINDPath(d.inventory.WorkingDirectory, journalPath) == name
				}
			}
			if journal {
				return "", errors.Join(ErrSecondaryFile, fs.ErrExist)
			}
		}
		if _, ok := d.bases[name]; ok {
			return "", ErrDraftConflict
		}
		d.bases[name] = FileRevision{Path: name}
		d.transferFiles[name] = true
	}
	return zoneFileToken(path)
}
