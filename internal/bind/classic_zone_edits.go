package bind

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"

	"github.com/dlukt/namedzone"
)

func (d *draftBuilder) planClassicZone(ctx context.Context, plan *draftZonePlan) error {
	kind := plan.Classic.Type
	// BIND ignores existing non-root hints. Keep those declarations
	// editable and removable while creating new hints only at the root.
	if plan.Zone.Name != "." && (kind == namedzone.ZoneRedirect ||
		kind == namedzone.ZoneHint && plan.Declaration == DraftCreateClassic) {
		return ErrZoneEditTarget
	}
	zone := Zone{Zone: namedzone.Zone{Type: kind}}
	if plan.Declaration != DraftCreateClassic {
		zone = Zone{}
		for _, match := range d.inventory.FindZones(plan.Zone) {
			if match.Type == kind {
				zone = match
				break
			}
		}
		if zone.Type == "" {
			return ErrZoneNotFound
		}
		if plan.Declaration == DraftRemoveClassic {
			return d.removeClassicZone(plan, zone)
		}
	}

	settings := plan.Classic.Settings
	var inserts []string
	for _, name := range ClassicZoneDirectives(kind) {
		values, set := settings[name]
		if !set {
			continue
		}
		current, editable := d.inventory.ClassicDirectiveInputs(zone, name)
		if !editable {
			return classicOptionError(name)
		}
		before, err := classicArgumentTokens(name, current)
		if err != nil {
			return err
		}
		after, err := classicArgumentTokens(name, values)
		if err != nil {
			return err
		}
		if slices.Equal(before, after) {
			continue
		}
		if name == "file" && len(values) != 0 {
			token, err := d.classicFile(ctx, plan, zone, values[0])
			if err != nil {
				return err
			}
			after[0] = token
		}
		option, err := zone.declared.single(name)
		if err != nil {
			return err
		}
		if option == nil {
			inserts = append(inserts, classicDirectiveText(name, after))
		} else if err := d.editClassicDirective(option.statement, name, before, after); err != nil {
			return err
		}
		plan.hasChange = true
	}

	// A redirect can switch between loading an approved local file and
	// receiving transfers. Reusing an existing file in the latter mode
	// would let named write to a path approved only for reading.
	if kind == namedzone.ZoneRedirect && zone.File != "" && fileRetained(zone, settings) &&
		zone.redirectTransfers() != classicTransfers(kind, zone, settings) {
		return classicOptionError("file")
	}
	if plan.Declaration == DraftCreateClassic {
		file, offset, indent, err := d.instance.zoneAdditionSite(d.inventory, ZoneDeclarationTarget{
			ID: plan.Zone, ConfigPath: plan.ConfigPath,
		}, kind)
		if err != nil {
			return err
		}
		before := file.syntax.Bytes()
		directives := append([]string{"type " + string(kind) + ";"}, inserts...)
		text := zoneDeclarationText(plan.Zone, before, offset, indent, directives)
		d.addConfigEdit(zoneConfigEdit(file.path, before, offset, offset, text))
		plan.hasChange = true
	} else if len(inserts) != 0 {
		closing := zone.close
		before := []byte(closing.file.text)
		offset, indent := blockInsertion(before, closing.offset)
		closing.offset = offset
		newline := configNewline(before)
		text := indent + strings.Join(inserts, newline+indent) + newline
		if offset > 0 && before[offset-1] != '\n' {
			text = newline + text
		}
		return d.replaceSecondaryClause(closing, offset, text)
	}
	return nil
}

func fileRetained(zone Zone, settings map[string][]string) bool {
	values, set := settings["file"]
	return !set || len(values) == 1 && values[0] == zone.File
}

func classicTransfers(kind namedzone.ZoneType, zone Zone, settings map[string][]string) bool {
	switch kind {
	case namedzone.ZoneMirror, namedzone.ZoneStub:
		return true
	case namedzone.ZoneRedirect:
		if values, set := settings["primaries"]; set {
			return len(values) != 0
		}
		return zone.redirectTransfers()
	default:
		return false
	}
}

func classicDirectiveText(name string, tokens []string) string {
	if ClassicZoneList(name) {
		return name + " { " + strings.Join(tokens, "; ") + "; };"
	}
	return name + " " + tokens[0] + ";"
}

func (d *draftBuilder) editClassicDirective(stmt configStatement, name string, before, after []string) error {
	if len(after) != 0 {
		if ClassicZoneList(name) {
			return d.replaceZoneList(stmt, before, after)
		}
		token, _, err := nextConfigToken(stmt.arguments())
		if err != nil || !token.isWord() {
			return ErrZoneEditTarget
		}
		return d.replaceSecondaryClause(stmt.argument, stmt.argument.offset+len(token.raw), after[0])
	}
	file, _, err := d.instance.zoneEditSource(d.inventory, stmt.start.file.path)
	if err != nil {
		return err
	}
	// Remove only the directive's tokens so intervening comments survive.
	tokens, err := configSettingTokens(file.text[stmt.start.offset:stmt.end.offset])
	if err != nil {
		return ErrZoneEditTarget
	}
	for _, token := range tokens {
		start := stmt.start.offset + token.offset
		d.addConfigReplacement(file.path, file.text, masterReplacement{textSpan: textSpan{start, start + len(token.raw)}})
	}
	return nil
}

func (d *draftBuilder) removeClassicZone(plan *draftZonePlan, zone Zone) error {
	for _, other := range d.inventory.Zones {
		if source, ok := d.inventory.InViewSource(other); ok && source.ID == zone.ID && source.Type == zone.Type {
			return &ConfigError{Source: other.Source, Directive: "zone", Err: ErrZoneReferenced}
		}
	}
	if zone.Source.End == zone.Source.Offset {
		return ErrZoneEditTarget
	}
	file, _, err := d.instance.zoneEditSource(d.inventory, zone.Source.File)
	if err != nil {
		return err
	}
	d.addConfigEdit(zoneConfigEdit(file.path, file.syntax.Bytes(), zone.Source.Offset, zone.Source.End, ""))
	plan.hasChange = true
	return nil
}

func (d *draftBuilder) classicFile(ctx context.Context, plan *draftZonePlan, zone Zone, name string) (token string, err error) {
	if classicTransfers(plan.Classic.Type, zone, plan.Classic.Settings) {
		token, err = d.newSecondaryFile(ctx, name)
		if err != nil {
			err = errors.Join(classicOptionError("file"), err)
		}
		return token, err
	}
	path, err := d.instance.additionMasterFile(ctx, d.inventory, name, false)
	if err != nil {
		return "", errors.Join(classicOptionError("file"), err)
	}
	token, err = zoneFileToken(path)
	if err != nil {
		return "", err
	}
	kind := plan.Classic.Type
	effective := zoneOptions(kind, d.inventory.GlobalOptions, d.inventory.GlobalOptions, zone.declared)
	for _, view := range d.inventory.Views {
		if view.Name == plan.Zone.View && view.Class == plan.Zone.Class {
			effective = zoneOptions(kind, d.inventory.GlobalOptions, view.EffectiveOptions, zone.declared)
			break
		}
	}
	raw := false
	if format, _ := effective.single("masterfile-format"); format != nil && kind == namedzone.ZoneRedirect {
		word, _ := format.statement.word()
		raw = strings.EqualFold(word, "raw")
	}
	if raw {
		resolved, text, err := d.instance.loadMasterSource(d.inventory.WorkingDirectory, path, d.remaining)
		if err != nil {
			return "", err
		}
		if int64(len(text)) > d.remaining {
			return "", ErrDraftLimit
		}
		d.remaining -= int64(len(text))
		if err := d.rememberMasterTarget(path, resolved); err != nil {
			return "", err
		}
		err = d.rememberBase(FileRevision{Path: resolved, Exists: true, Digest: sha256.Sum256([]byte(text))})
		plan.masterPaths = append(plan.masterPaths, resolved)
		return token, err
	}
	master, err := d.readMaster(ctx, plan.Zone, path, "", "")
	if err != nil {
		return "", err
	}
	if err := d.rememberMasterBases(master, ""); err != nil {
		return "", err
	}
	plan.masterPaths = append(plan.masterPaths, master.paths...)
	return token, nil
}
