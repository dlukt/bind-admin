package bind

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/miekg/dns"
)

var (
	ErrDraftSerialOrder       = errors.New("no SOA serial advances all file and loaded serials under RFC 1982")
	ErrDraftSerialUnavailable = errors.New("the running SOA serial could not be verified")
)

const serialHalfRange = 1 << 31

func serialAfter(a, b uint32) bool {
	distance := a - b
	return distance != 0 && distance < serialHalfRange
}

func nextSOASerial(bases []uint32) (uint32, error) {
	latest := bases[0]
	for _, serial := range bases[1:] {
		if serialAfter(serial, latest) {
			latest = serial
		}
	}
	// Checking every base also catches cycles and a distance of half the
	// serial space, including when incrementing creates that distance.
	next := latest + 1
	for _, serial := range bases {
		if !serialAfter(next, serial) {
			return 0, ErrDraftSerialOrder
		}
	}
	return next, nil
}

type draftSOASerial struct {
	files    []uint32
	targets  []draftSerialTarget
	initial  uint32
	advance  bool
	proposed uint32
}

type draftSerialTarget struct {
	zone    Zone
	wasLive bool
}

func (s draftSOASerial) proposal(live []uint32) (uint32, error) {
	if !s.advance && !slices.ContainsFunc(live, func(serial uint32) bool { return !serialAfter(s.initial, serial) }) {
		return s.initial, nil
	}
	bases := append(slices.Clone(s.files), live...)
	if len(bases) == 0 {
		return s.initial, nil
	}
	return nextSOASerial(bases)
}

// A nil value records a BIND-confirmed absence. A missing map entry
// means the running state could not be read.
func (b *Instance) readDraftSerials(ctx context.Context, zones []Zone) (map[ZoneID]*ZoneStatus, error) {
	statusContext, cancel := context.WithTimeout(ctx, b.runner.timeout)
	defer cancel()
	loaded := make(map[ZoneID]*ZoneStatus)
	slices.SortFunc(zones, func(a, b Zone) int { return compareDraftZone(a.ID, b.ID) })
	for _, zone := range zones {
		if statusContext.Err() != nil {
			break
		}
		status, err := b.ZoneStatus(statusContext, zone)
		switch {
		case err == nil:
			if zone.InlineSigning && zone.verifyInlineSource(status) != nil ||
				!zone.InlineSigning && (status.SignedSerial != nil || status.Dynamic != nil && *status.Dynamic) {
				return nil, ErrZoneStatusChanged
			}
			loaded[zone.ID] = &status
		case errors.Is(err, errZoneAbsent), errors.Is(err, ErrZoneUnloaded):
			loaded[zone.ID] = nil
		}
	}
	return loaded, ctx.Err()
}

func (b *Instance) verifyDraftSerials(ctx context.Context, draft *Draft) error {
	var zones []Zone
	for _, group := range draft.serials {
		for _, target := range group.targets {
			zones = append(zones, target.zone)
		}
	}
	loaded, err := b.readDraftSerials(ctx, zones)
	if err != nil {
		return err
	}
	for _, group := range draft.serials {
		var live []uint32
		for _, target := range group.targets {
			status, observed := loaded[target.zone.ID]
			if status != nil {
				live = append(live, status.Serial)
				if status.SignedSerial != nil {
					live = append(live, *status.SignedSerial)
				}
			}
			// An existing file edit requires a control response. A newly
			// declared zone can start with its initial serial when offline.
			if !observed && (group.advance || target.wasLive) {
				return ErrDraftSerialUnavailable
			}
		}
		proposed, err := group.proposal(live)
		if err != nil || proposed != group.proposed {
			return errors.Join(ErrDraftConflict, err)
		}
	}
	return nil
}

type draftSOARecord struct {
	entry        masterRecord
	source       *masterSource
	writeProblem error
}

func (s draftSOARecord) serial() uint32 { return s.entry.rr.(*dns.SOA).Serial }

func apexSOAs(m *MasterFile) []masterRecord {
	var apices []masterRecord
	for _, entry := range m.records {
		if entry.rr.Header().Rrtype == dns.TypeSOA && entry.rr.Header().Name == m.id.Name {
			apices = append(apices, entry)
		}
	}
	return apices
}

func (d *draftBuilder) candidateSOA(ctx context.Context, master *MasterFile) (draftSOARecord, error) {
	texts := make(map[string]string)
	for _, path := range master.paths {
		if candidate := d.files[path]; candidate != nil && !candidate.config {
			texts[path] = candidate.after
		}
	}
	if len(texts) != 0 {
		var err error
		master, err = d.scanDraftMaster(ctx, master, texts)
		if err != nil {
			return draftSOARecord{}, err
		}
	}
	apices := apexSOAs(master)
	if len(apices) == 0 {
		return draftSOARecord{}, &MasterFileError{Source: Source{File: master.path, Line: 1, Column: 1}, Err: ErrApexSOA}
	}
	entry := apices[0]
	problem := master.checkRecordPosition(entry)
	if problem == nil && len(apices) > 1 {
		problem = &SourceModeError{Source: entry.source, Reason: "the apex SOA appears at multiple positions"}
	}
	return draftSOARecord{entry: entry, source: master.files[entry.source.File], writeProblem: problem}, nil
}

func (d *draftBuilder) planSOASerials(ctx context.Context, affected map[ZoneID]*draftAffectedZone, draft *Draft) error {
	type serialGroup struct {
		proposal draftSOASerial
		members  []*draftAffectedZone
		live     []uint32
	}
	type serialLocation struct {
		path   string
		offset int
	}
	var groups []serialGroup
	bySource := make(map[serialLocation]int)
	for _, id := range slices.SortedFunc(maps.Keys(affected), compareDraftZone) {
		zone := affected[id]
		if zone.master == nil {
			continue
		}
		at := zone.soa.entry.source
		source := serialLocation{path: at.File, offset: at.Offset}
		index, exists := bySource[source]
		if !exists {
			index = len(groups)
			bySource[source] = index
			groups = append(groups, serialGroup{proposal: draftSOASerial{initial: zone.soa.serial()}})
		}
		group := &groups[index]
		group.members = append(group.members, zone)
		group.proposal.advance = group.proposal.advance || zone.advance
		if zone.Declaration != DraftCreate {
			for _, entry := range zone.master.records {
				group.proposal.files = append(group.proposal.files, entry.rr.(*dns.SOA).Serial)
			}
		}
		group.proposal.targets = append(group.proposal.targets, draftSerialTarget{zone: zone.target, wasLive: zone.ActiveSerial != nil})
		if zone.ActiveSerial != nil {
			group.live = append(group.live, *zone.ActiveSerial)
		}
		if zone.signedSerial != nil {
			group.live = append(group.live, *zone.signedSerial)
		}
	}

	patches := make(map[string][]masterReplacement)
	for _, group := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		proposal := group.proposal
		serial, err := proposal.proposal(group.live)
		soa := group.members[0].soa
		if err != nil {
			return &MasterFileError{Source: soa.entry.source, Err: err}
		}
		proposal.proposed = serial
		draft.serials = append(draft.serials, proposal)
		for _, zone := range group.members {
			zone.ProposedSerial = new(serial)
		}
		if serial == soa.serial() {
			continue
		}
		for _, zone := range group.members {
			if zone.soa.writeProblem != nil {
				return zone.soa.writeProblem
			}
		}
		path := soa.source.path
		if d.files[path] == nil {
			if d.inventory.files[path] != nil || !d.bases[path].Exists {
				return ErrDraftConflict
			}
			if err := d.instance.checkMasterWrite(soa.source); err != nil {
				return err
			}
			d.files[path] = &draftFile{before: soa.source.text, after: soa.source.text}
		}
		replacements, err := soa.replacements(serial)
		if err != nil {
			return &MasterFileError{Source: soa.entry.source, Err: err}
		}
		patches[path] = append(patches[path], replacements...)
	}
	for path, edits := range patches {
		file := d.files[path]
		// Positions refer to the unbumped candidate. Processing from right to
		// left keeps the offsets of the remaining serial patches valid.
		slices.SortFunc(edits, func(a, b masterReplacement) int { return b.start - a.start })
		for _, edit := range edits {
			if !file.replaceCandidateSpan(edit) {
				return ErrDraftConflict
			}
		}
		file.after = spliceMasterText(file.before, file.replacements)
	}
	return nil
}

func (s draftSOARecord) replacements(serial uint32) ([]masterReplacement, error) {
	stmt := s.entry.statement
	start := s.entry.header.rdataAt
	if !stmt.inheritsOwner {
		start++
	}
	tokens := stmt.tokens[start:]
	if first := tokens[0]; s.source.text[first.start:first.end] != `\#` {
		return []masterReplacement{{textSpan: tokens[2], text: strconv.FormatUint(uint64(serial), 10)}}, nil
	}

	// In RFC 3597 syntax the wire serial follows two uncompressed names.
	// Patch just its eight hex digits, even when they cross tokens or lines.
	soa := s.entry.rr.(*dns.SOA)
	var names [510]byte
	offset, err := dns.PackDomainName(soa.Ns, names[:], 0, nil, false)
	if err == nil {
		offset, err = dns.PackDomainName(soa.Mbox, names[:], offset, nil, false)
	}
	if err != nil {
		return nil, ErrMasterSyntax
	}
	skip, digits := 2*offset, fmt.Sprintf("%08x", serial)
	var edits []masterReplacement
	for _, token := range tokens[2:] {
		size := token.end - token.start
		if skip >= size {
			skip -= size
			continue
		}
		count := min(len(digits), size-skip)
		start := token.start + skip
		edits = append(edits, masterReplacement{textSpan: textSpan{start, start + count}, text: digits[:count]})
		digits = digits[count:]
		if len(digits) == 0 {
			return edits, nil
		}
		skip = 0
	}
	return nil, ErrMasterSyntax
}

// replaceCandidateSpan maps a token in the candidate to an unchanged span of
// the base or into a single existing replacement, keeping the diff positional.
func (f *draftFile) replaceCandidateSpan(edit masterReplacement) bool {
	delta, index := 0, 0
	for ; index < len(f.replacements); index++ {
		prior := &f.replacements[index]
		start := prior.start + delta
		end := start + len(prior.text)
		if edit.end <= start {
			break
		}
		if edit.start >= end {
			delta += len(prior.text) - (prior.end - prior.start)
			continue
		}
		if edit.start < start || edit.end > end {
			return false
		}
		prior.text = prior.text[:edit.start-start] + edit.text + prior.text[edit.end-start:]
		return true
	}
	edit.start -= delta
	edit.end -= delta
	f.replacements = slices.Insert(f.replacements, index, edit)
	return true
}
