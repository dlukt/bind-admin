package bind

import (
	"context"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"unicode"

	"github.com/dlukt/namedconf"
	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

// DefaultView is the name BIND uses for the implicit IN view.
const DefaultView = "_default"

const ZoneInView namedzone.ZoneType = "in-view"

// Include is an occurrence in parse order. Parent is the one-based index of
// the include that opened its source file, or zero for the main file.
type Include struct {
	Source Source
	Name   string
	Target string
	Parent int

	scope     configScope
	resume    configPosition
	argument  configPosition
	canAppend bool
}

// ZoneID identifies a zone by view, canonical class and absolute DNS name.
type ZoneID struct {
	View  string
	Class string
	Name  string
}

// NewZoneID uses the spelling reported by BIND for the implicit view and
// normalizes equivalent DNS classes and name spellings.
func NewZoneID(view, class, name string) (ZoneID, error) {
	if view == "" {
		view = DefaultView
	}
	if class == "" {
		class = "IN"
	}
	class, err := canonicalClass(class)
	if err != nil {
		return ZoneID{}, err
	}
	name, err = canonicalZoneName(name)
	if err != nil {
		return ZoneID{}, err
	}
	return ZoneID{View: view, Class: class, Name: name}, nil
}

// ZoneFile is the path in a zone's file directive. Path is absolute in BIND's
// final working directory. Call Instance.OpenRead before using the file.
type ZoneFile struct {
	Name   string
	Path   string
	Source Source

	argument configPosition
}

// Zone combines its typed declaration and configured effective options.
// InView identifies a shared zone in a previously configured view.
type Zone struct {
	namedzone.Zone
	ID               ZoneID
	Source           Source
	MasterFile       *ZoneFile
	InView           *ZoneID
	InlineSigning    bool // BIND configuration. ZoneStatus reports the live signing state.
	EffectiveOptions OptionSet

	close              configPosition
	declared           OptionSet
	sharedType         namedzone.ZoneType
	dnssecManualPolicy string
}

// View holds its typed declaration and configured options. The Zones and
// Includes declared in a view are available from the inventory.
type View struct {
	namedzone.View
	Source           Source
	Implicit         bool
	EffectiveOptions OptionSet

	start, close configPosition
}

// Inventory is a snapshot of the configured files and declarations in BIND
// parse order. It may contain sensitive configuration and is for server use.
type Inventory struct {
	MainConfig       string
	WorkingDirectory string
	Files            []string
	Includes         []Include
	GlobalOptions    OptionSet
	Views            []View
	Zones            []Zone

	files map[string]*configFile
	zones map[ZoneID][]int
}

// Syntax returns a file's concrete syntax tree with comments and unknown
// directives. Physical fragments are available as raw text. Treat the tree as
// read-only while using the inventory.
func (i *Inventory) Syntax(path string) (*namedconf.File, bool) {
	file, ok := i.files[path]
	if !ok {
		return nil, false
	}
	return file.syntax, true
}

// FindZones returns the declarations for a canonical ID. BIND allows hint,
// redirect and ordinary declarations to share a name.
func (i *Inventory) FindZones(id ZoneID) []Zone {
	var matches []Zone
	for _, index := range i.zones[id] {
		matches = append(matches, i.Zones[index])
	}
	return matches
}

// Inventory reads configured views and zones through the instance read grants.
func (b *Instance) Inventory(ctx context.Context) (*Inventory, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return nil, err
	}
	return scan.inventory(ctx)
}

func (scan *configScan) inventory(ctx context.Context) (*Inventory, error) {
	inv := &Inventory{
		MainConfig:       scan.main,
		WorkingDirectory: scan.directory,
		Files:            scan.paths,
		Includes:         scan.includes,
		files:            scan.files,
		zones:            make(map[ZoneID][]int),
	}
	if err := inv.collect(ctx, scan.statements); err != nil {
		return nil, err
	}
	return inv, nil
}

func (i *Inventory) collect(ctx context.Context, statements []configStatement) error {
	var views, topZones []configStatement
	policies := dnssecPolicies(statements)
	for _, stmt := range statements {
		switch stmt.keyword {
		case "options":
			if i.GlobalOptions != nil {
				return stmt.problem(syntaxError("options block is declared more than once"))
			}
			if !plainBlock(stmt) || stmt.arguments() != "" {
				return stmt.problem(syntaxError("expected an options block"))
			}
			i.GlobalOptions = collectOptions(stmt.body)
		case "view":
			views = append(views, stmt)
		case "zone":
			topZones = append(topZones, stmt)
		}
	}
	if len(views) == 0 {
		view := View{
			View:             namedzone.View{Name: DefaultView, Class: "IN"},
			Implicit:         true,
			EffectiveOptions: i.GlobalOptions,
		}
		i.Views = []View{view}
		return i.collectZones(ctx, view, topZones, policies)
	}
	if len(topZones) > 0 {
		return topZones[0].problem(syntaxError("zone requires a view when the configuration declares views"))
	}
	seen := make(map[[2]string]Source)
	for _, stmt := range views {
		declared := collectOptions(stmt.body)
		view, err := parseView(stmt, declared)
		if err != nil {
			return err
		}
		key := [2]string{view.Name, view.Class}
		if previous, ok := seen[key]; ok {
			return stmt.problem(duplicateDeclaration("view", previous))
		}
		seen[key] = view.Source
		view.EffectiveOptions = overlayOptions(i.GlobalOptions, declared)
		i.Views = append(i.Views, view)
		if err := i.collectZones(ctx, view, stmt.body, policies); err != nil {
			return err
		}
	}
	return nil
}

func (i *Inventory) collectZones(ctx context.Context, view View, statements []configStatement, policies map[string]dnssecPolicySettings) error {
	for _, stmt := range statements {
		if err := ctx.Err(); err != nil {
			return err
		}
		if stmt.keyword != "zone" {
			continue
		}
		zone, err := parseZone(stmt, view, i.GlobalOptions, i.WorkingDirectory)
		if err != nil {
			return err
		}
		for _, index := range i.zones[zone.ID] {
			previous := i.Zones[index]
			if zoneDeclarationGroup(previous.Type) == zoneDeclarationGroup(zone.Type) {
				return stmt.problem(duplicateDeclaration("zone", previous.Source))
			}
		}

		zone.configureSigning(policies)
		if zone.InView != nil {
			if err := i.setSharedOptions(&zone); err != nil {
				return err
			}
		}
		i.zones[zone.ID] = append(i.zones[zone.ID], len(i.Zones))
		i.Zones = append(i.Zones, zone)
	}
	return nil
}

func zoneDeclarationGroup(kind namedzone.ZoneType) namedzone.ZoneType {
	switch kind {
	case namedzone.ZoneHint, namedzone.ZoneRedirect:
		return kind
	default:
		return ""
	}
}

// InViewSource returns the data-bearing declaration resolved in parse order.
// A view can also have hint and redirect zones with the same name.
func (i *Inventory) InViewSource(zone Zone) (Zone, bool) {
	if zone.InView == nil || zone.sharedType == "" {
		return Zone{}, false
	}
	for _, index := range i.zones[*zone.InView] {
		if source := i.Zones[index]; source.Type == zone.sharedType {
			return source, true
		}
	}
	return Zone{}, false
}

func (i *Inventory) setSharedOptions(zone *Zone) error {
	local := zone.EffectiveOptions
	for _, index := range i.zones[*zone.InView] {
		source := i.Zones[index]
		if source.ID.View == zone.ID.View {
			continue
		}
		switch source.Type {
		case ZoneInView, namedzone.ZoneForward, namedzone.ZoneHint, namedzone.ZoneRedirect:
			continue
		}
		zone.sharedType = source.Type
		options := maps.Clone(source.EffectiveOptions)
		options["in-view"] = local["in-view"]
		for _, name := range []string{"forward", "forwarders"} {
			// Forwarding is local to the referencing view.
			delete(options, name)
			if values := local[name]; len(values) > 0 {
				options[name] = values
			}
		}
		zone.EffectiveOptions = options
		return nil
	}
	return local["in-view"][0].statement.problem(syntaxError("referenced zone must be declared in an earlier view"))
}

func duplicateDeclaration(kind string, previous Source) error {
	return fmt.Errorf("%w: %s is already declared at %s:%d:%d",
		errConfigSyntax, kind, previous.File, previous.Line, previous.Column)
}

func parseView(stmt configStatement, declared OptionSet) (View, error) {
	name, class, err := blockIdentity(stmt)
	if err != nil {
		return View{}, stmt.problem(err)
	}
	if class == "" {
		class = "IN"
	}
	cfg, err := typedConfig("view", declared, "match-clients match-destinations recursion")
	if err != nil {
		return View{}, stmt.problem(errConfigSyntax)
	}
	view := cfg.Views[0]
	view.Name, view.Class = name, class
	return View{View: view, Source: stmt.source(), start: stmt.start, close: stmt.close}, nil
}

func parseZone(stmt configStatement, view View, global OptionSet, directory string) (Zone, error) {
	name, class, err := blockIdentity(stmt)
	if err != nil {
		return Zone{}, stmt.problem(err)
	}
	if class == "" {
		class = view.Class
	}
	if class != view.Class {
		return Zone{}, stmt.problem(syntaxError("zone class does not match the view"))
	}
	id, err := NewZoneID(view.Name, class, name)
	if err != nil {
		return Zone{}, stmt.problem(err)
	}

	declared := collectOptions(stmt.body)
	zone := Zone{ID: id, Source: stmt.source(), close: stmt.close, declared: declared}
	if err := zone.readDataSource(stmt, declared, directory); err != nil {
		return Zone{}, err
	}
	cfg, err := typedConfig("zone", declared,
		"type forward allow-update allow-transfer dnssec-policy")
	if err != nil {
		return Zone{}, stmt.problem(errConfigSyntax)
	}
	zone.Zone = cfg.Zones[0]
	zone.Primaries, zone.PrimariesRef = declared.endpoints("primaries")
	zone.AlsoNotify, _ = declared.endpoints("also-notify")
	forwarders, _ := declared.endpoints("forwarders")
	for _, server := range forwarders {
		zone.Forwarders = append(zone.Forwarders, namedzone.Forwarder{
			Address: server.Address, Port: server.Port, TLS: server.TLS,
		})
	}
	zone.Name, zone.Class = name, class
	switch {
	case zone.InView != nil:
		zone.Type = ZoneInView
	case zone.Type == "master":
		zone.Type = namedzone.ZonePrimary
	case zone.Type == "slave":
		zone.Type = namedzone.ZoneSecondary
	}
	if zone.MasterFile != nil {
		zone.File = zone.MasterFile.Name
	}
	zone.EffectiveOptions = zoneOptions(zone.Type, global, view.EffectiveOptions, declared)
	return zone, nil
}

func (z *Zone) readDataSource(stmt configStatement, declared OptionSet, directory string) error {
	typeDecl, err := declared.single("type")
	if err != nil {
		return err
	}
	inView, err := declared.single("in-view")
	if err != nil {
		return err
	}
	switch {
	case typeDecl == nil && inView == nil:
		return stmt.problem(syntaxError("zone requires type or in-view"))
	case typeDecl != nil && inView != nil:
		return inView.statement.problem(syntaxError("zone declares both type and in-view"))
	case typeDecl != nil:
		if value, err := typeDecl.statement.word(); err != nil || strings.ContainsFunc(value, unicode.IsSpace) {
			return typeDecl.statement.problem(syntaxError("expected one zone type"))
		}
	case inView != nil:
		name, err := inView.statement.word()
		if err != nil {
			return inView.statement.problem(err)
		}
		z.InView = &ZoneID{View: name, Class: z.ID.Class, Name: z.ID.Name}
	}
	file, err := declared.single("file")
	if err != nil {
		return err
	}
	if file != nil {
		name, err := file.statement.path()
		if err != nil {
			return file.statement.problem(err)
		}
		z.MasterFile = &ZoneFile{
			Name: name, Path: absoluteBINDPath(directory, name), Source: file.Source,
			argument: file.statement.argument,
		}
	}
	return nil
}

func plainBlock(stmt configStatement) bool {
	return stmt.hasBlock() && skipTrivia(stmt.trailing) == ""
}

func blockIdentity(stmt configStatement) (name, class string, err error) {
	if !plainBlock(stmt) {
		return "", "", syntaxError("expected a name and a block")
	}
	first, rest, err := nextConfigToken(stmt.arguments())
	if err != nil || !first.isWord() || first.value() == "" {
		return "", "", syntaxError("expected a name")
	}
	second, rest, err := nextConfigToken(rest)
	if err != nil || skipTrivia(rest) != "" {
		return "", "", syntaxError("expected a name and optional DNS class")
	}
	if second.kind == 0 {
		return first.value(), "", nil
	}
	if !second.isWord() {
		return "", "", syntaxError("expected a DNS class")
	}
	class, err = canonicalClass(second.value())
	return first.value(), class, err
}

func (t configToken) isWord() bool { return t.kind == 'w' || t.kind == '"' }

func (s configStatement) word() (string, error) {
	token, rest, err := nextConfigToken(s.arguments())
	if s.hasBlock() || err != nil || !token.isWord() || token.value() == "" || skipTrivia(rest) != "" {
		return "", syntaxError("expected one value")
	}
	return token.value(), nil
}

func canonicalClass(class string) (string, error) {
	switch class = strings.ToUpper(class); class {
	case "IN", "NONE", "ANY":
		return class, nil
	case "CHAOS", "CH":
		return "CH", nil
	case "HESIOD", "HS":
		return "HS", nil
	}
	if value, ok := strings.CutPrefix(class, "CLASS"); ok {
		number, err := strconv.ParseUint(strings.TrimPrefix(value, "+"), 10, 16)
		if err == nil {
			if name := dns.ClassToString[uint16(number)]; name != "" && name != "CS" {
				return name, nil
			}
			return fmt.Sprintf("CLASS%d", number), nil
		}
	}
	return "", syntaxError("invalid DNS class")
}

func canonicalZoneName(name string) (string, error) {
	if name == "@" {
		return ".", nil
	}
	if name == "" || !validDNSEscapes(name) {
		return "", syntaxError("invalid DNS zone name")
	}
	// The wire representation removes differences between escaped spellings.
	var wire [255]byte
	size, err := dns.PackDomainName(dns.Fqdn(name), wire[:], 0, nil, false)
	if err != nil {
		return "", syntaxError("invalid DNS zone name")
	}
	unpacked, _, err := dns.UnpackDomainName(wire[:size], 0)
	if err != nil {
		return "", syntaxError("invalid DNS zone name")
	}
	return dns.CanonicalName(unpacked), nil
}

func validDNSEscapes(name string) bool {
	for {
		_, after, found := strings.Cut(name, "\\")
		if !found {
			return true
		}
		if after == "" {
			return false
		}
		if after[0] < '0' || after[0] > '9' {
			name = after[1:]
			continue
		}
		if len(after) < 3 {
			return false
		}
		if _, err := strconv.ParseUint(after[:3], 10, 8); err != nil {
			return false
		}
		name = after[3:]
	}
}
