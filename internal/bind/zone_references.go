package bind

import (
	"slices"

	"github.com/dlukt/namedzone"
)

const (
	catalogZonesDirective   = "catalog-zones"
	responsePolicyDirective = "response-policy"
)

// ZoneReference identifies a zone named in an effective view directive.
// Source locates the entry, which can be inherited or supplied by an include.
type ZoneReference struct {
	ID     ZoneID
	Source Source
}

func (i *Inventory) CatalogZones() []ZoneReference {
	return i.zoneReferences(catalogZonesDirective)
}

func (i *Inventory) ResponsePolicyZones() []ZoneReference {
	return i.zoneReferences(responsePolicyDirective)
}

func (i *Inventory) zoneReferences(directive string) []ZoneReference {
	var refs []ZoneReference
	for _, view := range i.Views {
		refs = appendZoneReferences(refs, view, directive)
	}
	return refs
}

func appendZoneReferences(refs []ZoneReference, view View, directive string) []ZoneReference {
	for _, option := range view.EffectiveOptions[directive] {
		for _, entry := range option.statement.body {
			if entry.keyword != "zone" {
				continue
			}
			name, _, err := nextConfigToken(entry.arguments())
			if err != nil || !name.isWord() {
				continue
			}
			id, err := NewZoneID(view.Name, view.Class, name.value())
			if err == nil {
				refs = append(refs, ZoneReference{ID: id, Source: entry.source()})
			}
		}
	}
	return refs
}

func (i *Inventory) isResponsePolicyZone(id ZoneID) bool {
	for _, view := range i.Views {
		if view.Name == id.View && view.Class == id.Class {
			return slices.ContainsFunc(appendZoneReferences(nil, view, responsePolicyDirective), func(ref ZoneReference) bool {
				return ref.ID == id
			})
		}
	}
	return false
}

// CatalogDeclaration returns the ordinary primary or secondary that supplies
// the catalog data. Unrelated declarations can share the same name.
func (i *Inventory) CatalogDeclaration(id ZoneID) (Zone, bool) {
	for _, zone := range i.FindZones(id) {
		switch zone.Type {
		case namedzone.ZonePrimary, namedzone.ZoneSecondary, ZoneInView:
			return zone, true
		}
	}
	return Zone{}, false
}

// Policy order and modifiers are part of the effective configuration. For a
// changed view, list its previous and proposed policy zones in policy order.
func changedResponsePolicyZones(before, after *Inventory) []ZoneID {
	policyViews := func(inventory *Inventory) map[DraftView][]Option {
		views := make(map[DraftView][]Option, len(inventory.Views))
		for _, view := range inventory.Views {
			views[DraftView{Name: view.Name, Class: view.Class}] = view.EffectiveOptions[responsePolicyDirective]
		}
		return views
	}
	prior, next := policyViews(before), policyViews(after)
	seen := make(map[ZoneID]bool)
	var zones []ZoneID
	for _, inventory := range []*Inventory{before, after} {
		for _, view := range inventory.Views {
			key := DraftView{Name: view.Name, Class: view.Class}
			if slices.EqualFunc(prior[key], next[key], func(a, b Option) bool {
				return optionArguments(a.statement, true) == optionArguments(b.statement, true)
			}) {
				continue
			}
			for _, ref := range appendZoneReferences(nil, view, responsePolicyDirective) {
				if !seen[ref.ID] {
					zones = append(zones, ref.ID)
					seen[ref.ID] = true
				}
			}
		}
	}
	return zones
}

// A shared zone can also serve the same policy data in another view.
func (i *Inventory) servesResponsePolicyData(id ZoneID) bool {
	if i.isResponsePolicyZone(id) {
		return true
	}
	for _, zone := range i.FindZones(id) {
		if zone.InView != nil && i.isResponsePolicyZone(*zone.InView) {
			return true
		}
	}
	return false
}
