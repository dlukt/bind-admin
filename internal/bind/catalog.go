package bind

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

var (
	ErrCatalogData     = errors.New("catalog data has no valid SOA or supported schema version")
	ErrCatalogTransfer = errors.New("catalog could not be read from its DNS view")
)

type CatalogMember struct {
	Name   string
	Owner  string
	Source Source
}

// CatalogSnapshot describes membership listed by one SOA revision of a
// catalog. File is empty when read by AXFR from the configured DNS view.
type CatalogSnapshot struct {
	File    string
	Serial  uint32
	Version string
	Members []CatalogMember
}

// ReadCatalog reads only the selected declaration. File reads (including
// includes and raw transfer copies) use the instance read grants.
func (b *Instance) ReadCatalog(ctx context.Context, workingDir string, zone Zone) (CatalogSnapshot, error) {
	var format string
	switch zone.Type {
	case namedzone.ZonePrimary:
		format = "text"
	case namedzone.ZoneSecondary:
		format = "raw"
	default:
		return CatalogSnapshot{}, ErrZoneNotFound
	}
	reader := newCatalogReader(zone.ID)
	if zone.MasterFile == nil {
		if err := b.transferCatalog(ctx, zone.ID, &reader); err != nil {
			return CatalogSnapshot{}, err
		}
		return reader.finish()
	}
	master, err := b.readStoredZoneFile(ctx, workingDir, zone, format)
	if err != nil {
		return CatalogSnapshot{}, err
	}
	reader.snapshot.File = master.Path()
	for _, record := range master.records {
		source := record.source
		if master.syntheticPositions {
			source = Source{}
		}
		reader.add(record.rr, source)
	}
	return reader.finish()
}

type catalogReader struct {
	id             ZoneID
	class          uint16
	version, zones string
	snapshot       CatalogSnapshot
	soa            *dns.SOA
	badSOA         bool
	versions       int
}

func newCatalogReader(id ZoneID) catalogReader {
	class, _ := masterClass(id.Class)
	suffix := strings.TrimSuffix(id.Name, ".")
	return catalogReader{id: id, class: class, version: dns.Fqdn("version." + suffix), zones: dns.Fqdn("zones." + suffix)}
}

func (r *catalogReader) add(rr dns.RR, source Source) {
	header := rr.Header()
	if header.Class != r.class {
		return
	}
	owner := dns.CanonicalName(header.Name)
	switch record := rr.(type) {
	case *dns.SOA:
		if owner == r.id.Name {
			if r.soa == nil {
				r.soa = record
			} else if !dns.IsDuplicate(r.soa, record) {
				r.badSOA = true
			}
		}
	case *dns.TXT:
		if owner == r.version {
			r.versions++
			if len(record.Txt) == 1 {
				r.snapshot.Version = record.Txt[0]
			}
		}
	case *dns.PTR:
		// Subordinate properties can contain PTRs. Only immediate children
		// of the zones branch are member entries in catalog schemas 1 and 2.
		if dns.CountLabel(owner) != dns.CountLabel(r.zones)+1 || !dns.IsSubDomain(r.zones, owner) {
			return
		}
		name, err := canonicalZoneName(record.Ptr)
		if err == nil {
			r.snapshot.Members = append(r.snapshot.Members, CatalogMember{Name: name, Owner: owner, Source: source})
		}
	}
}

func (r *catalogReader) finish() (CatalogSnapshot, error) {
	if r.soa == nil || r.badSOA || r.versions != 1 || (r.snapshot.Version != "1" && r.snapshot.Version != "2") {
		return CatalogSnapshot{}, ErrCatalogData
	}
	r.snapshot.Serial = r.soa.Serial
	slices.SortStableFunc(r.snapshot.Members, func(a, b CatalogMember) int {
		if order := cmp.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return cmp.Compare(a.Owner, b.Owner)
	})
	r.snapshot.Members = slices.CompactFunc(r.snapshot.Members, func(a, b CatalogMember) bool {
		return a.Name == b.Name && a.Owner == b.Owner
	})
	return r.snapshot, nil
}
