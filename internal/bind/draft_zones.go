package bind

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/dlukt/namedzone"
)

type draftAffectedZone struct {
	DraftZone
	target       Zone
	master       *MasterFile
	soa          draftSOARecord
	advance      bool
	reload       bool
	signedSerial *uint32
}

func (d *draftBuilder) projectZones(ctx context.Context, plans []*draftZonePlan, draft *Draft) error {
	affected := make(map[ZoneID]*draftAffectedZone)
	classicEdits := make(map[ZoneID]namedzone.ZoneType)
	var additions, configured []Zone
	for _, plan := range plans {
		if !plan.hasChange {
			continue
		}
		if plan.Declaration.IsClassic() {
			if plan.Declaration == DraftEditClassic && zoneDeclarationGroup(plan.Classic.Type) == "" {
				classicEdits[plan.Zone] = plan.Classic.Type
			}
			draft.preview.Zones = append(draft.preview.Zones,
				DraftZone{ID: plan.Zone, Kind: plan.Classic.Type, Declaration: plan.Declaration})
			continue
		}
		zone := &draftAffectedZone{
			DraftZone: DraftZone{ID: plan.Zone, Declaration: plan.Declaration},
			master:    plan.master,
		}
		if plan.Declaration.IsSecondary() {
			affected[plan.Zone] = zone
			continue
		}
		if plan.existing != nil {
			zone.target = *plan.existing
			zone.SerialRelevant = true
			zone.reload = plan.Declaration == ""
			configured = append(configured, zone.target)
		} else {
			zone.target = Zone{ID: plan.Zone, Zone: namedzone.Zone{Type: namedzone.ZonePrimary}}
			additions = append(additions, zone.target)
		}
		zone.advance = zone.reload || (plan.Declaration == DraftImport && len(plan.ownEdits) != 0)
		if plan.master != nil {
			var err error
			zone.soa, err = d.candidateSOA(ctx, plan.master)
			if err != nil {
				return err
			}
		}
		affected[plan.Zone] = zone
	}

	edited := make(map[string]bool)
	for path, candidate := range d.files {
		if !candidate.config && d.bases[path].Exists {
			edited[path] = true
		}
	}
	// A declaration can be absent on disk while BIND still has the zone loaded.
	addedSerials, err := d.instance.readDraftSerials(ctx, additions)
	if err != nil {
		return err
	}
	for id, zone := range affected {
		if active := addedSerials[id]; active != nil {
			zone.ActiveSerial = new(active.Serial)
			zone.signedSerial = active.SignedSerial
			zone.SerialRelevant = true
		}
		if zone.master != nil && (zone.advance || zone.ActiveSerial != nil && !serialAfter(zone.soa.serial(), *zone.ActiveSerial)) {
			if path := zone.soa.source.path; d.bases[path].Exists {
				edited[path] = true
			}
		}
	}
	dependents, err := d.masterDependents(ctx, affected, edited)
	if err != nil {
		return err
	}
	loaded, err := d.instance.readDraftSerials(ctx, append(configured, dependents...))
	if err != nil {
		return err
	}
	for id, status := range loaded {
		if status != nil {
			affected[id].ActiveSerial = new(status.Serial)
			affected[id].signedSerial = status.SignedSerial
		}
	}
	if err := d.planSOASerials(ctx, affected, draft); err != nil {
		return err
	}

	for _, zone := range d.inventory.Zones {
		if zone.InView == nil {
			continue
		}
		if origin, ok := d.inventory.InViewSource(zone); ok && classicEdits[origin.ID] == origin.Type {
			draft.preview.Zones = append(draft.preview.Zones, DraftZone{ID: zone.ID, Kind: ZoneInView})
		}
		if source := affected[*zone.InView]; source != nil && source.reload {
			affected[zone.ID] = &draftAffectedZone{DraftZone: DraftZone{ID: zone.ID, ProposedSerial: source.ProposedSerial}}
		}
	}
	for _, id := range slices.SortedFunc(maps.Keys(affected), compareDraftZone) {
		zone := affected[id]
		draft.preview.Zones = append(draft.preview.Zones, zone.DraftZone)
		if zone.reload {
			draft.preview.Reload = append(draft.preview.Reload, id)
		}
	}
	slices.SortStableFunc(draft.preview.Zones, func(a, b DraftZone) int {
		return compareDraftZone(a.ID, b.ID)
	})
	views := make(map[DraftView]bool)
	for _, zone := range draft.preview.Zones {
		view := DraftView{Name: zone.ID.View, Class: zone.ID.Class}
		if !views[view] {
			views[view] = true
			draft.preview.Views = append(draft.preview.Views, view)
		}
	}
	return nil
}

// masterDependents follows edited files and the SOA files of affected static
// primaries. A serial in an include can itself affect additional zones.
func (d *draftBuilder) masterDependents(ctx context.Context, affected map[ZoneID]*draftAffectedZone, edited map[string]bool) ([]Zone, error) {
	if len(edited) == 0 {
		return nil, nil
	}
	type masterDependency struct {
		zone   Zone
		master *MasterFile
		err    error
	}
	byPath := make(map[string][]masterDependency)
	nonStatic := make(map[string]bool)
	for _, zone := range d.inventory.Zones {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if zone.MasterFile == nil {
			continue
		}
		path, err := d.instance.read.resolve("", zone.MasterFile.Path)
		if err != nil {
			continue
		}
		if !zone.HasStaticPrimarySource() {
			nonStatic[path.absolute()] = true
			continue
		}
		if affected[zone.ID] != nil {
			continue
		}
		master, err := d.readMaster(ctx, zone.ID, zone.MasterFile.Path, "", "")
		if errors.Is(err, ErrDraftLimit) || errors.Is(err, ErrMasterLimit) {
			return nil, err
		}
		dep := masterDependency{zone: zone, master: master, err: err}
		if err != nil {
			byPath[path.absolute()] = append(byPath[path.absolute()], dep)
			continue
		}
		master.records = apexSOAs(master)
		for _, path := range master.paths {
			byPath[path] = append(byPath[path], dep)
		}
	}

	var dependents []Zone
	pending := slices.Sorted(maps.Keys(edited))
	for len(pending) > 0 {
		path := pending[0]
		pending = pending[1:]
		if nonStatic[path] {
			return nil, ErrDraftConflict
		}
		for _, dep := range byPath[path] {
			if affected[dep.zone.ID] != nil {
				continue
			}
			if dep.err != nil {
				return nil, dep.err
			}
			if err := d.rememberMasterBases(dep.master, ""); err != nil {
				return nil, err
			}
			soa, err := d.candidateSOA(ctx, dep.master)
			if err != nil {
				return nil, err
			}
			affected[dep.zone.ID] = &draftAffectedZone{
				DraftZone: DraftZone{ID: dep.zone.ID, SerialRelevant: true},
				target:    dep.zone, master: dep.master, soa: soa, advance: true, reload: true,
			}
			dependents = append(dependents, dep.zone)
			if path := soa.source.path; !edited[path] {
				edited[path] = true
				pending = append(pending, path)
			}
		}
	}
	return dependents, nil
}
