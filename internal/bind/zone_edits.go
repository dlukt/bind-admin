package bind

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlukt/namedzone"
)

var (
	ErrZoneExists       = errors.New("an ordinary zone already has this identity")
	ErrZoneNotFound     = errors.New("zone declaration was not found")
	ErrNotStaticPrimary = errors.New("zone is not a static file-backed primary")
	ErrZoneReferenced   = errors.New("zone is referenced by an in-view declaration")
	ErrZoneEditTarget   = errors.New("cannot edit the requested configuration source")
)

// ZoneDeclarationTarget selects a view by zone identity and optionally an
// absolute configuration file from the inventory. An empty ConfigPath selects
// the main file for the implicit view or the file declaring the explicit view.
type ZoneDeclarationTarget struct {
	ID         ZoneID
	ConfigPath string
}

// ConfigFileEdit holds the base and candidate bytes for a configuration file.
// Start and End bound the replaced bytes in Before, with End exclusive. The
// bytes can contain sensitive configuration and are for server use.
type ConfigFileEdit struct {
	Path          string
	Before, After []byte
	Start, End    int
}

// ZoneDeclarationProposal holds a configuration edit and the resolved path
// where BIND reads the zone data. MasterFileExists describes the observed base.
// The caller supplies the new masterfile contents when applying a create.
type ZoneDeclarationProposal struct {
	ID               ZoneID
	File             ConfigFileEdit
	MasterFilePath   string
	MasterFileExists bool
}

// ProposeZoneCreate prepares a declaration for a new masterfile. Relative
// masterfile paths start at the configured directory for newly managed zones.
// The target must be absent and covered by both read and write grants.
func (b *Instance) ProposeZoneCreate(ctx context.Context, target ZoneDeclarationTarget, masterFile string) (ZoneDeclarationProposal, error) {
	return b.proposeZoneAdditionFromDisk(ctx, target, masterFile, true)
}

// ProposeZoneImport prepares a declaration for an existing readable text
// masterfile. Relative masterfile paths start at BIND's final working directory.
func (b *Instance) ProposeZoneImport(ctx context.Context, target ZoneDeclarationTarget, masterFile string) (ZoneDeclarationProposal, error) {
	return b.proposeZoneAdditionFromDisk(ctx, target, masterFile, false)
}

func (b *Instance) proposeZoneAdditionFromDisk(ctx context.Context, target ZoneDeclarationTarget, masterFile string, create bool) (ZoneDeclarationProposal, error) {
	id, err := NewZoneID(target.ID.View, target.ID.Class, target.ID.Name)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	inv, err := b.Inventory(ctx)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	target.ID = id
	return b.proposeZoneAddition(ctx, inv, target, masterFile, create)
}

func (b *Instance) proposeZoneAddition(ctx context.Context, inv *Inventory, target ZoneDeclarationTarget, masterFile string, create bool) (ZoneDeclarationProposal, error) {
	file, offset, indent, err := b.zoneAdditionSite(inv, target, namedzone.ZonePrimary)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	path, err := b.additionMasterFile(ctx, inv, masterFile, create)
	if err != nil {
		return ZoneDeclarationProposal{}, fmt.Errorf("masterfile: %w", err)
	}
	pathToken, err := zoneFileToken(path)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	before := file.syntax.Bytes()
	insert := primaryDeclaration(target.ID, pathToken, before, offset, indent)
	return ZoneDeclarationProposal{
		ID: target.ID, File: zoneConfigEdit(file.path, before, offset, offset, insert),
		MasterFilePath: path, MasterFileExists: !create,
	}, nil
}

func (b *Instance) zoneAdditionSite(inv *Inventory, target ZoneDeclarationTarget, kind namedzone.ZoneType) (*configFile, int, string, error) {
	id := target.ID
	var view *View
	for _, candidate := range inv.Views {
		if candidate.Name == id.View && candidate.Class == id.Class {
			view = &candidate
			break
		}
	}
	if view == nil {
		return nil, 0, "", fmt.Errorf("%w: no view with the selected name and class", ErrZoneEditTarget)
	}
	for _, existing := range inv.FindZones(id) {
		if zoneDeclarationGroup(existing.Type) == zoneDeclarationGroup(kind) {
			return nil, 0, "", ErrZoneExists
		}
	}

	configPath := target.ConfigPath
	if configPath == "" {
		configPath = view.Source.File
		if view.Implicit {
			configPath = inv.MainConfig
		}
	}
	file, include, err := b.zoneEditSource(inv, configPath)
	if err != nil {
		return nil, 0, "", err
	}
	offset, indent, err := zoneInsertion(view, file, include, file.syntax.Bytes())
	return file, offset, indent, err
}

func zoneFileToken(path string) (string, error) {
	pathToken := quote + strings.ReplaceAll(path, quote, escapedQuote) + quote
	token, rest, err := nextConfigToken(pathToken)
	if !validPath(path) || err != nil || rest != "" || token.value() != path {
		return "", fmt.Errorf("masterfile: %w: path cannot be quoted in BIND", errInvalidPath)
	}
	return pathToken, nil
}

// ProposeZoneRemove prepares removal of the exact static primary declaration
// for id. The returned edit covers the configuration file and preserves the
// masterfile path for the caller.
func (b *Instance) ProposeZoneRemove(ctx context.Context, id ZoneID) (ZoneDeclarationProposal, error) {
	id, err := NewZoneID(id.View, id.Class, id.Name)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	inv, err := b.Inventory(ctx)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	zone, err := inv.staticPrimary(id)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	return b.removePrimary(ctx, inv, zone)
}

func (i *Inventory) staticPrimary(id ZoneID) (Zone, error) {
	matches := i.FindZones(id)
	for _, zone := range matches {
		if zone.IsStaticPrimary() {
			return zone, nil
		}
	}
	if len(matches) == 0 {
		return Zone{}, ErrZoneNotFound
	}
	return Zone{}, ErrNotStaticPrimary
}

func (b *Instance) removePrimary(ctx context.Context, inv *Inventory, zone Zone) (ZoneDeclarationProposal, error) {
	for _, other := range inv.Zones {
		if err := ctx.Err(); err != nil {
			return ZoneDeclarationProposal{}, err
		}
		if other.InView != nil && *other.InView == zone.ID {
			return ZoneDeclarationProposal{}, &ConfigError{Source: other.Source, Directive: "zone", Err: ErrZoneReferenced}
		}
	}
	if zone.Source.End == zone.Source.Offset {
		return ZoneDeclarationProposal{}, &ConfigError{
			Source: zone.Source, Directive: "zone",
			Err: fmt.Errorf("%w: declaration spans configuration files", ErrZoneEditTarget),
		}
	}
	file, _, err := b.zoneEditSource(inv, zone.Source.File)
	if err != nil {
		return ZoneDeclarationProposal{}, err
	}
	master, err := b.read.resolvePath(inv.WorkingDirectory, zone.MasterFile.Name, true)
	if err == nil && master.info != nil {
		err = checkReadableMasterFile(master)
	}
	if err != nil {
		return ZoneDeclarationProposal{}, fmt.Errorf("masterfile: %w", err)
	}
	before := file.syntax.Bytes()
	return ZoneDeclarationProposal{
		ID: zone.ID, File: zoneConfigEdit(file.path, before, zone.Source.Offset, zone.Source.End, ""),
		MasterFilePath: master.absolute(), MasterFileExists: master.info != nil,
	}, nil
}

// IsStaticPrimary reports whether BIND manages this file-backed primary
// without dynamic updates or inline signing.
func (zone Zone) IsStaticPrimary() bool {
	if zone.Type != namedzone.ZonePrimary || zone.MasterFile == nil {
		return false
	}
	return !primaryHasUpdates(zone.EffectiveOptions) && !primaryHasSigning(zone.EffectiveOptions)
}

func primaryHasSigning(opts OptionSet) bool {
	for _, policy := range opts["dnssec-policy"] {
		value, err := policy.statement.word()
		if err != nil || !strings.EqualFold(value, "none") {
			return true
		}
	}
	for _, signing := range opts["inline-signing"] {
		value, err := signing.statement.word()
		if err != nil {
			return true
		}
		switch strings.ToLower(value) {
		case "no", "false", "0":
		default:
			return true
		}
	}
	return false
}

func primaryHasUpdates(opts OptionSet) bool {
	if len(opts["update-policy"]) != 0 {
		return true
	}
	for _, update := range opts["allow-update"] {
		stmt := update.statement
		// BIND marks an explicitly empty ACL as dynamic. Its static form
		// is the built-in "none" ACL, which is equivalent to "!any".
		if !plainBlock(stmt) || stmt.arguments() != "" || len(stmt.body) == 0 {
			return true
		}
		for _, item := range stmt.body {
			head := skipTrivia(item.head)
			word := "none"
			if suffix, negated := strings.CutPrefix(head, "!"); negated {
				head, word = suffix, "any"
			}
			token, rest, err := nextConfigToken(head)
			if err != nil || !token.isWord() || item.hasBlock() ||
				!strings.EqualFold(token.value(), word) || skipTrivia(rest) != "" {
				return true
			}
		}
	}
	return false
}

func (b *Instance) zoneEditSource(inv *Inventory, name string) (*configFile, *Include, error) {
	if !filepath.IsAbs(name) {
		return nil, nil, fmt.Errorf("%w: expected an absolute configuration path", ErrZoneEditTarget)
	}
	path, err := b.read.resolve("", name)
	if err != nil {
		return nil, nil, fmt.Errorf("configuration source: %w", err)
	}
	file := inv.files[path.absolute()]
	if file == nil || !path.info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%w: file is outside the inventory", ErrZoneEditTarget)
	}
	var include *Include
	for index := range inv.Includes {
		if inv.Includes[index].Target == file.path {
			if include != nil {
				return nil, nil, fmt.Errorf("%w: file is included more than once", ErrZoneEditTarget)
			}
			include = &inv.Includes[index]
		}
	}
	if err := b.checkZoneWriteGrant(path); err != nil {
		return nil, nil, fmt.Errorf("configuration source: %w", err)
	}
	return file, include, nil
}

func zoneInsertion(view *View, file *configFile, include *Include, before []byte) (offset int, indent string, err error) {
	if view.Implicit && (include == nil || (include.canAppend && include.scope.kind == topLevel)) {
		return len(before), "", nil
	}
	// The closing brace is an insertion point even when the start of the
	// view is in another file. zoneEditSource has checked for shared files.
	if !view.Implicit && view.close.file == file {
		offset, indent := blockInsertion(before, view.close.offset)
		return offset, indent, nil
	}
	if !view.Implicit && include != nil && include.canAppend && include.scope.view == view.start {
		return len(before), "", nil
	}
	return 0, "", fmt.Errorf("%w: file does not declare zones in the selected view", ErrZoneEditTarget)
}

func blockInsertion(before []byte, closeBrace int) (int, string) {
	line := bytes.LastIndexByte(before[:closeBrace], '\n') + 1
	if prefix := before[line:closeBrace]; len(bytes.Trim(prefix, " \t")) == 0 {
		return line, string(prefix) + "\t"
	}
	return closeBrace, "\t"
}

// Express these label bytes as DNS escapes so the configuration string lexer
// can pass their meaning to BIND's DNS name parser.
var zoneNameInConfig = strings.NewReplacer(`\\`, `\092`, `\"`, `\034`)

func primaryDeclaration(id ZoneID, pathToken string, before []byte, offset int, indent string) string {
	return zoneDeclarationText(id, before, offset, indent, []string{
		"type primary;", "file " + pathToken + ";", "allow-update { none; };",
		"dnssec-policy none;", "masterfile-format text;",
	})
}

func configNewline(before []byte) string {
	if first := bytes.IndexByte(before, '\n'); first > 0 && before[first-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

func zoneDeclarationText(id ZoneID, before []byte, offset int, indent string, directives []string) string {
	newline := configNewline(before)
	var text strings.Builder
	if offset > 0 && before[offset-1] != '\n' {
		text.WriteString(newline)
	}
	fmt.Fprintf(&text, "%szone \"%s\" %s {%s", indent, zoneNameInConfig.Replace(id.Name), id.Class, newline)
	for _, directive := range directives {
		fmt.Fprintf(&text, "%s\t%s%s", indent, directive, newline)
	}
	fmt.Fprintf(&text, "%s};%s", indent, newline)
	return text.String()
}

func zoneConfigEdit(path string, before []byte, start, end int, replacement string) ConfigFileEdit {
	after := make([]byte, 0, len(before)-(end-start)+len(replacement))
	after = append(after, before[:start]...)
	after = append(after, replacement...)
	after = append(after, before[end:]...)
	return ConfigFileEdit{Path: path, Before: before, After: after, Start: start, End: end}
}

func (b *Instance) additionMasterFile(ctx context.Context, inv *Inventory, name string, create bool) (string, error) {
	dir := inv.WorkingDirectory
	if create {
		dir = b.cfg.ManagedZonesDir
	}
	path, err := b.read.resolvePath(dir, name, create)
	if err != nil {
		return "", err
	}
	if create {
		if path.info != nil {
			return "", fs.ErrExist
		}
		if err := b.checkZoneWriteGrant(path); err != nil {
			return "", err
		}
		for _, existing := range inv.Zones {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if existing.MasterFile != nil {
				other, err := b.read.resolvePath(inv.WorkingDirectory, existing.MasterFile.Name, true)
				if err == nil && other.absolute() == path.absolute() {
					return "", fmt.Errorf("%w: path is already configured for a zone", fs.ErrExist)
				}
			}
		}
	} else {
		if inv.files[path.absolute()] != nil {
			return "", fmt.Errorf("%w: path is an active configuration file", errPathType)
		}
		if err := checkReadableMasterFile(path); err != nil {
			return "", err
		}
	}
	return path.absolute(), nil
}

func checkReadableMasterFile(path resolvedPath) error {
	file, err := path.openRead()
	if err != nil {
		return err
	}
	return file.Close()
}

func (b *Instance) checkZoneWriteGrant(path resolvedPath) error {
	dir, err := b.openZoneWriteDir(path)
	if err != nil {
		return err
	}
	return dir.Close()
}

func (b *Instance) openZoneWriteDir(path resolvedPath) (dir *os.Root, err error) {
	parent := filepath.Dir(path.absolute())
	readDir, err := b.read.resolve("", parent)
	if err != nil {
		return nil, err
	}
	writeDir, err := b.write.resolve("", parent)
	if err != nil {
		return nil, err
	}
	root, err := writeDir.openDir()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = root.Close()
		}
	}()
	writeInfo, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	if !readDir.info.IsDir() || readDir.absolute() != parent || writeDir.absolute() != parent ||
		!os.SameFile(readDir.info, writeInfo) {
		return nil, fmt.Errorf("%w: read and write grants resolve to different directories", ErrZoneEditTarget)
	}
	info, err := root.Lstat(filepath.Base(path.absolute()))
	if path.info == nil {
		if errors.Is(err, fs.ErrNotExist) {
			return root, nil
		}
		if err == nil {
			return nil, fs.ErrExist
		}
	}
	if err != nil {
		return nil, err
	}
	if !os.SameFile(path.info, info) {
		return nil, fmt.Errorf("%w: read and write grants resolve to different files", ErrZoneEditTarget)
	}
	return root, nil
}
