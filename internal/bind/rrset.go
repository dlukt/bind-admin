package bind

import (
	"errors"

	"github.com/miekg/dns"
)

var (
	ErrRRsetTTL       = errors.New("RRset records must share one TTL")
	ErrRRsetCNAME     = errors.New("CNAME must have one target and may only coexist with DNSSEC metadata")
	ErrApexSOA        = errors.New("zone requires exactly one SOA at its apex")
	ErrApexNS         = errors.New("zone requires an NS RRset at its apex")
	ErrZoneMembership = errors.New("record owner is outside the zone")
	ErrZoneClass      = errors.New("record class differs from the zone class")
)

// RRsetKey identifies a set in the zone's class. Covers is zero except for
// SIG and RRSIG, whose sets are grouped by their covered type.
type RRsetKey struct {
	Owner  string
	Type   uint16
	Covers uint16
}

// NewRRsetKey parses editable RRset identity using the zone apex as the
// default origin. coveredType applies to SIG and RRSIG.
func NewRRsetKey(zone ZoneID, owner, recordType, coveredType string) (RRsetKey, error) {
	name, err := masterName(owner, zone.Name)
	if err != nil {
		return RRsetKey{}, err
	}
	if !dns.IsSubDomain(zone.Name, name) {
		return RRsetKey{}, ErrZoneMembership
	}
	typ, ok := masterType(recordType)
	if !ok || !validMasterType(typ) {
		return RRsetKey{}, ErrRRsetChange
	}
	key := RRsetKey{Owner: name, Type: typ}
	if typ == dns.TypeSIG || typ == dns.TypeRRSIG {
		if key.Covers, ok = masterType(coveredType); !ok || !validMasterType(key.Covers) {
			return RRsetKey{}, ErrRRsetChange
		}
	} else if coveredType != "" {
		return RRsetKey{}, ErrRRsetChange
	}
	return key, nil
}

// RRsetRecord contains a parsed record and its position in the file. A
// generated record refers to the $GENERATE directive that produced it.
type RRsetRecord struct {
	RR        dns.RR
	Source    Source
	Generated bool
}

// RData returns the parsed record data in masterfile presentation format.
func (record RRsetRecord) RData() string { return rrPresentationData(record.RR) }

type RRset struct {
	RRsetKey
	Records []RRsetRecord
}

// RRsets returns copies of the sets and records in first encounter order.
// Use Validate to check the DNS rules for the loaded zone.
func (m *MasterFile) RRsets() []RRset {
	indices := make(map[RRsetKey]int)
	var sets []RRset
	for _, entry := range m.records {
		key := rrsetKey(entry.rr)
		i, ok := indices[key]
		if !ok {
			i = len(sets)
			indices[key] = i
			sets = append(sets, RRset{RRsetKey: key})
		}
		sets[i].Records = append(sets[i].Records, RRsetRecord{
			RR: dns.Copy(entry.rr), Source: entry.source, Generated: entry.generated,
		})
	}
	return sets
}

func rrsetKey(rr dns.RR) RRsetKey {
	key := RRsetKey{Owner: rr.Header().Name, Type: rr.Header().Rrtype}
	switch r := rr.(type) {
	case *dns.SIG:
		key.Covers = r.TypeCovered
	case *dns.RRSIG:
		key.Covers = r.TypeCovered
	}
	return key
}

// Validate checks the RRsets of a text zone, including records from
// $INCLUDE and $GENERATE. BIND candidate checking is a separate step.
func (m *MasterFile) Validate() error {
	return validateMasterRecords(m.id, m.path, m.records)
}

func validateMasterRecords(id ZoneID, path string, records []masterRecord) error {
	class, _ := masterClass(id.Class)
	seen := make(map[RRsetKey]dns.RR)
	cname := make(map[string]bool)
	otherData := make(map[string]bool)
	hasSOA, hasNS := false, false
	for _, entry := range records {
		rr := entry.rr
		key := rrsetKey(rr)
		err := validateMasterRecord(entry, id, class, key, seen[key])
		if err != nil {
			return &MasterFileError{Source: entry.source, Err: err}
		}
		seen[key] = rr
		switch key.Type {
		case dns.TypeCNAME:
			cname[key.Owner] = true
		case dns.TypeNSEC, dns.TypeRRSIG, dns.TypeKEY, dns.TypeSIG:
			// BIND allows these DNSSEC records at aliases.
		default:
			otherData[key.Owner] = true
		}
		if cname[key.Owner] && otherData[key.Owner] {
			return &MasterFileError{Source: entry.source, Err: ErrRRsetCNAME}
		}
		if key.Owner == id.Name {
			hasSOA = hasSOA || key.Type == dns.TypeSOA
			hasNS = hasNS || key.Type == dns.TypeNS
		}
	}
	apex := Source{File: path, Line: 1, Column: 1}
	if !hasSOA {
		return &MasterFileError{Source: apex, Err: ErrApexSOA}
	}
	if !hasNS {
		return &MasterFileError{Source: apex, Err: ErrApexNS}
	}
	return nil
}

func validateMasterRecord(entry masterRecord, id ZoneID, class uint16, key RRsetKey, previous dns.RR) error {
	rr := entry.rr
	switch {
	case !dns.IsSubDomain(id.Name, key.Owner):
		return ErrZoneMembership
	case rr.Header().Class != class:
		return ErrZoneClass
	case key.Type == dns.TypeSOA && (key.Owner != id.Name || previous != nil && !dns.IsDuplicate(previous, rr)):
		return ErrApexSOA
	case key.Type == dns.TypeCNAME && previous != nil && !dns.IsDuplicate(previous, rr):
		return ErrRRsetCNAME
	case previous != nil && previous.Header().Ttl != rr.Header().Ttl:
		return ErrRRsetTTL
	default:
		return nil
	}
}
