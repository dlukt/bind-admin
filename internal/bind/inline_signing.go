package bind

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/dlukt/namedzone"
)

var (
	ErrInlineSigningSource = errors.New("the approved unsigned zone source could not be verified")
	ErrInlineSigningRecord = errors.New("this record is managed by BIND inline signing")
)

type dnssecPolicySettings struct {
	inlineSigning bool
	manualMode    bool
}

func dnssecPolicies(statements []configStatement) map[string]dnssecPolicySettings {
	policies := map[string]dnssecPolicySettings{
		"default":  {inlineSigning: true},
		"insecure": {inlineSigning: true},
	}
	for _, stmt := range statements {
		if stmt.keyword != dnssecPolicyDirective {
			continue
		}
		name, _, err := blockIdentity(stmt)
		if err == nil && name != "none" {
			options := collectOptions(stmt.body)
			policies[name] = dnssecPolicySettings{
				inlineSigning: dnssecBooleanOption(options, "inline-signing", true),
				manualMode:    dnssecBooleanOption(options, "manual-mode", false),
			}
		}
	}
	return policies
}

func (zone *Zone) configureSigning(policies map[string]dnssecPolicySettings) {
	if !zone.SupportsDNSSECStatus() {
		return
	}
	options, err := zone.EffectiveOptions.single(dnssecPolicyDirective)
	if err != nil || options == nil {
		return
	}
	name, err := options.statement.word()
	if err != nil {
		return
	}
	if policy, found := policies[name]; found {
		zone.InlineSigning = dnssecBooleanOption(zone.declared, "inline-signing", policy.inlineSigning)
		if policy.manualMode {
			zone.dnssecManualPolicy = name
		}
	}
}

func dnssecBooleanOption(options OptionSet, directive string, defaultValue bool) bool {
	option, err := options.single(directive)
	if err != nil {
		return false
	}
	if option == nil {
		return defaultValue
	}
	word, err := option.statement.word()
	if err != nil {
		return false
	}
	switch strings.ToLower(word) {
	case "yes", "true", "1":
		return true
	default:
		return false
	}
}

// HasStaticPrimarySource reports whether record edits can use the configured
// file. With inline signing it is the unsigned source of the served zone.
func (zone Zone) HasStaticPrimarySource() bool {
	return zone.Type == namedzone.ZonePrimary && loadsMaster(zone) &&
		(zone.IsStaticPrimary() || zone.InlineSigning && !primaryHasUpdates(zone.EffectiveOptions))
}

func (inventory *Inventory) staticPrimarySource(id ZoneID) (Zone, error) {
	matches := inventory.FindZones(id)
	for _, zone := range matches {
		if zone.HasStaticPrimarySource() {
			return zone, nil
		}
	}
	if len(matches) == 0 {
		return Zone{}, ErrZoneNotFound
	}
	return Zone{}, ErrNotStaticPrimary
}

// ReadStaticPrimarySource opens the record source with the existing read
// grants. Derived signed files cannot be opened through the source editor.
func (b *Instance) ReadStaticPrimarySource(ctx context.Context, inventory *Inventory, zone Zone) (*MasterFile, error) {
	if !zone.HasStaticPrimarySource() {
		return nil, ErrNotStaticPrimary
	}
	master, err := b.ReadMasterFile(ctx, inventory.WorkingDirectory, zone.ID, zone.MasterFile.Path)
	if err != nil {
		return nil, err
	}
	if err := checkSigningPaths(b.signingPaths(inventory), master.paths); err != nil {
		return nil, err
	}
	if err := zone.validateUnsignedRecords(master); err != nil {
		return nil, err
	}
	return master, nil
}

func (zone Zone) journalName() (string, error) {
	option, err := zone.EffectiveOptions.single("journal")
	if err != nil {
		return "", err
	}
	if option != nil {
		return option.statement.path()
	}
	return zone.MasterFile.Name + ".jnl", nil
}

// signingPaths identifies files owned by BIND's inline-signing workflow. Keep
// their resolved paths as well so a masterfile include cannot edit an alias.
func (b *Instance) signingPaths(inventory *Inventory) map[string]bool {
	paths := make(map[string]bool)
	for _, zone := range inventory.Zones {
		if !zone.InlineSigning || zone.MasterFile == nil {
			continue
		}
		source := zone.MasterFile.Name
		names := []string{source + ".signed", source + ".signed.jnl"}
		if journal, err := zone.journalName(); err == nil {
			names = append(names, journal)
		}
		if zone.Type != namedzone.ZonePrimary || zone.IsDynamicPrimary() {
			names = append(names, source)
		}
		for _, name := range names {
			paths[absoluteBINDPath(inventory.WorkingDirectory, name)] = true
			if path, err := b.read.resolvePath(inventory.WorkingDirectory, name, true); err == nil {
				paths[path.absolute()] = true
			}
		}
	}
	return paths
}

func checkSigningPaths(managed map[string]bool, paths []string) error {
	for _, path := range paths {
		if managed[path] {
			return &MasterFileError{Source: Source{File: path, Line: 1}, Err: ErrInlineSigningSource}
		}
	}
	return nil
}

// RecordWritableByUpdate excludes SOA and the RR types owned by BIND.
func (zone Zone) RecordWritableByUpdate(typ uint16) bool {
	return DynamicRRsetEditable(typ) && (!zone.InlineSigning || typ != zone.signingStateType())
}

func (zone Zone) managesSigningRecord(typ uint16) bool {
	return zone.InlineSigning && (signingRecordType(typ) || typ == zone.signingStateType())
}

func (zone Zone) signingStateType() uint16 {
	option, _ := zone.EffectiveOptions.single("sig-signing-type")
	if option != nil {
		word, _ := option.statement.word()
		if parsed, err := strconv.ParseUint(word, 10, 16); err == nil {
			return uint16(parsed)
		}
	}
	return 65534
}

func (zone Zone) validateUnsignedRecords(master *MasterFile) error {
	if !zone.InlineSigning {
		return nil
	}
	private := zone.signingStateType()
	for _, record := range master.records {
		if typ := record.rr.Header().Rrtype; signingRecordType(typ) || typ == private {
			return &MasterFileError{Source: record.source, Err: ErrInlineSigningRecord}
		}
	}
	return nil
}

func (zone Zone) verifyInlineSource(status ZoneStatus) error {
	if !zone.InlineSigning || zone.MasterFile == nil || status.InlineSigned == nil ||
		!*status.InlineSigned || status.SignedSerial == nil || status.Dynamic == nil ||
		*status.Dynamic != primaryHasUpdates(zone.EffectiveOptions) {
		return ErrZoneStatusChanged
	}
	// RNDC lists the configured file first, followed by any includes.
	name := zone.MasterFile.Name
	if status.sourceFiles != name && !strings.HasPrefix(status.sourceFiles, name+", ") {
		return ErrZoneStatusChanged
	}
	return nil
}

// The signed AXFR cannot supply the source SOA or TTLs while BIND is signing
// changes. Replay the unsigned journal in a private checker workspace.
func (b *Instance) readInlineUpdateSource(ctx context.Context, zone Zone, directory string) (_ *MasterFile, err error) {
	inputs := newCandidateInputs(b, nil)
	workspace, err := openCandidateWorkspace(b.cfg.StateDir, inputs)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, workspace.close()) }()

	candidate, err := workspace.stageZone(ctx, directory, zone)
	if err != nil {
		return nil, err
	}
	journal, err := zone.journalName()
	if err != nil {
		return nil, err
	}
	path, text, err := inputs.read(directory, journal)
	var journalArgs []string
	switch {
	case err == nil:
		file := workspace.newFile(path, text)
		if err := workspace.write(file); err != nil {
			return nil, err
		}
		journalArgs = []string{"-J", file.path()}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}

	format := "text"
	if candidate.raw {
		format = "raw"
	}
	master, err := b.decodeStoredZone(ctx, zone.ID, candidate.master.source, format, candidate.master.path(),
		[]*os.File{workspace.handle}, journalArgs...)
	if err != nil {
		return nil, err
	}
	return master, errors.Join(master.Validate(), zone.validateUnsignedRecords(master))
}
