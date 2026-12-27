package bind

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

type draftActivationPlan struct {
	Reconfigure          bool
	Reload               []ZoneID
	RestoreReload        []ZoneID
	Zones                []draftActivationZone
	Guards               []FileRevision
	MasterPaths          map[string]string
	OriginalConfigPaths  []string
	CandidateConfigPaths []string
}

type draftActivationZone struct {
	ID             ZoneID
	Secondary      bool
	Kind           namedzone.ZoneType
	ResponsePolicy bool
	Before         *activationZoneImage
	After          *activationZoneImage
	BeforeSOA      *activationSOASource
	Initial        DraftZoneObservation
}

type activationZoneImage struct {
	SOA           *dns.SOA
	Witness       *activationRRset
	AllowUnloaded bool
	InlineSigning bool
}

// Keep position data for the original SOA even when the candidate changes
// its spelling. One field can span several tokens in RFC 3597 syntax.
type activationSOASource struct {
	Path  string
	Hex   bool
	Spans []struct{ Start, End int }
}

type activationRRset struct {
	Owner   string
	Type    uint16
	Records []string
}

func (b *Instance) planDraftActivation(ctx context.Context, draft *Draft) (*draftActivationPlan, error) {
	before := newCandidateInputs(b, draft)
	clear(before.edits)
	after := newCandidateInputs(b, draft)
	oldInventory, err := b.activationInventory(ctx, before)
	if err != nil {
		return nil, err
	}
	newInventory, err := b.activationInventory(ctx, after)
	if err != nil {
		return nil, err
	}
	plan := &draftActivationPlan{
		Reconfigure:          draft.preview.Reconfigure,
		Reload:               draft.preview.Reload,
		RestoreReload:        slices.Clone(draft.preview.Reload),
		OriginalConfigPaths:  draft.baseConfigPaths,
		CandidateConfigPaths: draft.configPaths,
		MasterPaths:          maps.Clone(draft.masterPaths),
	}
	guards := maps.Clone(before.bases)
	for path := range draft.transferFiles {
		delete(guards, path) // BIND owns these files after activation.
	}
	for _, change := range draft.preview.Zones {
		if change.Kind == ZoneInView {
			continue // The classic zone in the source view is observed separately.
		}
		if change.Declaration.IsClassic() {
			// A hint or forward declaration is installed by reconfig but
			// has no entry in RNDC's zone status table.
			if change.Kind == namedzone.ZoneHint || change.Kind == namedzone.ZoneForward {
				continue
			}
			zone := draftActivationZone{ID: change.ID, Kind: change.Kind}
			zone.Before = classicActivationImage(oldInventory, change)
			zone.After = classicActivationImage(newInventory, change)
			zone.Initial, err = b.observeDraftZone(ctx, zone)
			if err == nil {
				err = verifyClassicControl(zone.Initial, zone.Before)
			}
			if err != nil {
				return nil, &DraftActivationError{Operation: "read-live-state", Zone: zone.ID, Err: err}
			}
			plan.Zones = append(plan.Zones, zone)
			continue
		}
		if _, err := rndcZoneArguments(change.ID); err != nil {
			return nil, err
		}
		if change.Declaration.IsSecondary() {
			zone := draftActivationZone{ID: change.ID, Secondary: true, After: &activationZoneImage{}}
			if change.Declaration == DraftEditSecondary {
				zone.Before = &activationZoneImage{}
			}
			zone.Initial, err = b.observeDraftZone(ctx, zone)
			if err == nil {
				err = verifySecondaryControl(zone.Initial, zone.Before)
			}
			if err != nil {
				return nil, &DraftActivationError{Operation: "read-live-state", Zone: zone.ID, Err: err}
			}
			plan.Zones = append(plan.Zones, zone)
			continue
		}
		zone := draftActivationZone{ID: change.ID, ResponsePolicy: oldInventory.servesResponsePolicyData(change.ID) ||
			newInventory.servesResponsePolicyData(change.ID)}
		// Direct queries to policy data can be refused by ACL or affected by
		// rewriting. RNDC verifies the installed policy-zone serial by view.
		if !zone.ResponsePolicy {
			if _, err := b.dnsViewTarget(change.ID); err != nil {
				return nil, &DraftActivationError{Operation: "dns-target", Zone: change.ID, Err: err}
			}
		}
		oldMaster, oldSource, err := activationMaster(ctx, before, oldInventory, change.ID, plan.MasterPaths)
		if err != nil && change.Declaration != DraftRemove {
			return nil, err
		}
		if oldMaster != nil {
			zone.Before, zone.BeforeSOA = activationImage(oldMaster, draft, oldInventory, change.ID, oldSource.InlineSigning)
			if change.Declaration == DraftRemove {
				plan.RestoreReload = append(plan.RestoreReload, change.ID)
			}
			for _, source := range oldMaster.files {
				guards[source.path] = FileRevision{Path: source.path, Exists: true, Digest: sha256.Sum256([]byte(source.text))}
			}
		} else if change.Declaration == DraftRemove {
			// A broken masterfile can be removed. Recovery still needs to
			// prove that its prior declaration can be loaded.
			zone.Before = &activationZoneImage{}
		}
		newMaster, newSource, err := activationMaster(ctx, after, newInventory, change.ID, plan.MasterPaths)
		if err != nil {
			return nil, err
		}
		if newMaster != nil {
			zone.After, _ = activationImage(newMaster, draft, newInventory, change.ID, newSource.InlineSigning)
			if zone.After.SOA == nil || change.ProposedSerial == nil || zone.After.SOA.Serial != *change.ProposedSerial {
				return nil, ErrDraftConflict
			}
		}
		zone.Initial, err = b.observeDraftZone(ctx, zone)
		if err != nil {
			return nil, &DraftActivationError{Operation: "read-live-state", Zone: zone.ID, Err: err}
		}
		plan.Zones = append(plan.Zones, zone)
	}
	for _, edit := range draft.files {
		delete(guards, edit.Base.Path)
	}
	for _, path := range slices.Sorted(maps.Keys(guards)) {
		plan.Guards = append(plan.Guards, guards[path])
	}
	return plan, nil
}

func (b *Instance) activationInventory(ctx context.Context, inputs *candidateInputs) (*Inventory, error) {
	scan, err := b.scanConfigFrom(ctx, inputs.open)
	if err != nil {
		return nil, err
	}
	return scan.inventory(ctx)
}

func classicActivationImage(inventory *Inventory, change DraftZone) *activationZoneImage {
	for _, zone := range inventory.FindZones(change.ID) {
		if zone.Type == change.Kind {
			return &activationZoneImage{AllowUnloaded: zone.mayBeUnloaded()}
		}
	}
	return nil
}

func activationMaster(ctx context.Context, inputs *candidateInputs, inventory *Inventory, id ZoneID, paths map[string]string) (*MasterFile, Zone, error) {
	matches := inventory.FindZones(id)
	for _, zone := range matches {
		source := id
		if zone.InView != nil {
			if origin, ok := inventory.InViewSource(zone); ok && origin.HasStaticPrimarySource() {
				source = origin.ID
			} else {
				continue
			}
		} else if !zone.HasStaticPrimarySource() {
			continue
		}
		master, err := inventory.staticPrimarySource(source)
		if err != nil {
			return nil, Zone{}, err
		}
		result, err := scanMasterFile(ctx, source, master.MasterFile.Path, func(name string, _ int64) (string, string, error) {
			return inputs.read(inventory.WorkingDirectory, name)
		})
		if err != nil {
			return nil, Zone{}, err
		}
		for name, path := range result.targets {
			key := absoluteBINDPath(inventory.WorkingDirectory, name)
			if prior := paths[key]; prior != "" && prior != path {
				return nil, Zone{}, ErrDraftConflict
			}
			paths[key] = path
		}
		return result, master, nil
	}
	return nil, Zone{}, nil
}

func activationImage(master *MasterFile, draft *Draft, inventory *Inventory, id ZoneID, inlineSigning bool) (*activationZoneImage, *activationSOASource) {
	image := &activationZoneImage{InlineSigning: inlineSigning}
	apices := apexSOAs(master)
	if len(apices) == 0 {
		return image, nil
	}
	entry := apices[0]
	image.SOA = entry.rr.(*dns.SOA)
	if !inventory.servesResponsePolicyData(id) {
		image.Witness = activationWitness(master, draft, inventory, id)
	}
	if len(apices) != 1 || master.checkRecordPosition(entry) != nil {
		return image, nil
	}
	source := draftSOARecord{entry: entry, source: master.files[entry.source.File]}
	edits, err := source.replacements(0)
	if err != nil {
		return image, nil
	}
	field := &activationSOASource{Path: entry.source.File}
	for _, edit := range edits {
		field.Spans = append(field.Spans, struct{ Start, End int }{edit.start, edit.end})
		field.Hex = field.Hex || len(edit.text) != 1
	}
	field.Hex = field.Hex || len(edits) > 1
	return image, field
}

// Where a changed RRset can be queried directly, use its data as an
// additional witness. Delegated names and wildcard expansion have different
// query semantics, so the authoritative apex SOA is used for those edits.
func activationWitness(master *MasterFile, draft *Draft, inventory *Inventory, id ZoneID) *activationRRset {
	for _, change := range draft.changes {
		if change.Zone != master.id {
			continue
		}
		for _, rrset := range change.RRsets {
			switch rrset.Type {
			case dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypePTR, dns.TypeTXT:
			default:
				continue
			}
			owner, err := masterName(rrset.Owner, master.id.Name)
			if err != nil || strings.HasPrefix(owner, "*.") || !directDNSOwner(master, inventory, id, owner) {
				continue
			}
			witness := &activationRRset{Owner: owner, Type: rrset.Type}
			for _, entry := range master.records {
				if header := entry.rr.Header(); header.Name == owner && header.Rrtype == rrset.Type {
					witness.Records = append(witness.Records, entry.rr.String())
				}
			}
			if len(witness.Records) != 0 || !hasDNSWildcard(master) {
				return witness
			}
		}
	}
	return nil
}

func hasDNSWildcard(master *MasterFile) bool {
	return slices.ContainsFunc(master.records, func(entry masterRecord) bool {
		return strings.HasPrefix(entry.rr.Header().Name, "*.")
	})
}

func directDNSOwner(master *MasterFile, inventory *Inventory, id ZoneID, owner string) bool {
	for _, zone := range inventory.Zones {
		if zone.ID.View == id.View && zone.ID.Class == id.Class && zone.ID != id &&
			dns.IsSubDomain(id.Name, zone.ID.Name) && dns.IsSubDomain(zone.ID.Name, owner) {
			return false
		}
	}
	for _, entry := range master.records {
		h := entry.rr.Header()
		if (h.Rrtype == dns.TypeNS && h.Name != id.Name || h.Rrtype == dns.TypeDNAME && h.Name != owner) &&
			dns.IsSubDomain(h.Name, owner) {
			return false
		}
	}
	return true
}

func verifyDraftDependencies(ctx context.Context, b *Instance, draft *Draft) error {
	if len(draft.serials) == 0 {
		return nil
	}
	current, err := b.ProposeDraft(ctx, draft.changes...)
	if err != nil {
		return errors.Join(ErrDraftConflict, err)
	}
	if !slices.Equal(draft.bases, current.bases) || !slices.Equal(draft.files, current.files) ||
		!slices.Equal(draft.preview.Reload, current.preview.Reload) {
		return ErrDraftConflict
	}
	return nil
}
