package bind

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

var (
	ErrDynamicDraft       = errors.New("DNS UPDATE requires a single dynamic zone and live activation")
	ErrDynamicRecord      = errors.New("this record is managed by BIND or unsupported in DNS UPDATE")
	ErrDynamicRejected    = errors.New("BIND refused DNS UPDATE")
	ErrDynamicUnconfirmed = errors.New("the result of DNS UPDATE could not be verified")
)

type dynamicUpdate struct {
	id    ZoneID
	edits []dynamicRRsetEdit
}

type dynamicRRsetEdit struct {
	key           RRsetKey
	before, after []dns.RR
}

// DraftDNSUpdateResult contains only the observed outcome of the DNS action.
type DraftDNSUpdateResult struct {
	Zone   ZoneID
	Serial *uint32
}

// DynamicRRsetEditable excludes the apex SOA and DNSSEC records that belong
// to BIND's serial and signing workflows. DS at delegations remains editable.
func DynamicRRsetEditable(typ uint16) bool {
	return typ != dns.TypeSOA && validMasterType(typ) && !signingRecordType(typ)
}

func signingRecordType(typ uint16) bool {
	switch typ {
	case dns.TypeSIG, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM,
		dns.TypeKEY, dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY:
		return true
	default:
		return false
	}
}

func (b *Instance) proposeDynamicDraft(ctx context.Context, scan *configScan, inventory *Inventory, zone Zone, change DraftChange) (*Draft, error) {
	target, err := b.dynamicZone(scan, inventory, zone)
	if err != nil {
		return nil, err
	}
	snapshot, err := b.dynamicSnapshot(ctx, target)
	if err != nil {
		return nil, err
	}
	master := snapshot.source
	update, err := planDynamicUpdate(ctx, target, master, change.RRsets)
	if err != nil {
		return nil, err
	}
	if err := update.validateCandidate(master); err != nil {
		return nil, err
	}
	draft := &Draft{
		unit: b.cfg.Unit, changes: []DraftChange{change}, dnsUpdate: update,
		baseConfigPaths: configPaths(scan.main, scan.directory, scan.includes),
	}
	for _, path := range scan.paths {
		draft.bases = append(draft.bases, FileRevision{Path: path, Exists: true, Digest: sha256.Sum256([]byte(scan.files[path].text))})
	}
	if len(update.edits) != 0 {
		diff := update.diff()
		draft.preview = DraftPreview{
			RRsetDiff: &diff,
			Views:     []DraftView{{Name: zone.ID.View, Class: zone.ID.Class}},
			Zones:     []DraftZone{{ID: zone.ID, ActiveSerial: master.SOASerial(), SerialRelevant: true}},
		}
	}
	return draft, nil
}

func planDynamicUpdate(ctx context.Context, target dynamicZone, master *MasterFile, changes []RRsetChange) (*dynamicUpdate, error) {
	existing := dynamicRRsets(master)
	update := &dynamicUpdate{id: master.id}
	seen := make(map[RRsetKey]bool)
	var inputBytes int64
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		owner, err := masterName(change.Owner, master.id.Name)
		if err != nil {
			return nil, err
		}
		if !dns.IsSubDomain(master.id.Name, owner) {
			return nil, ErrZoneMembership
		}
		key := RRsetKey{Owner: owner, Type: change.Type}
		if !target.zone.RecordWritableByUpdate(key.Type) {
			return nil, ErrDynamicRecord
		}
		if seen[key] || change.Covers != 0 || change.TTL > maxMasterTTL {
			return nil, ErrRRsetChange
		}
		seen[key] = true
		if len(change.RData) > masterRecordLimit {
			return nil, ErrDraftLimit
		}
		edit := dynamicRRsetEdit{key: key, before: existing[key]}
		for _, value := range change.RData {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			inputBytes += int64(len(value))
			if inputBytes > dns.MaxMsgSize {
				return nil, ErrDraftLimit
			}
			rr, err := parseReplacementRecord(master.id.Name, target.class, key, change.TTL, value)
			if err != nil {
				return nil, err
			}
			if !containsDynamicRR(edit.after, rr) {
				edit.after = append(edit.after, rr)
			}
		}
		if !equalDynamicRRset(edit.before, edit.after) {
			update.edits = append(update.edits, edit)
		}
	}
	return update, nil
}

func dynamicRRsets(master *MasterFile) map[RRsetKey][]dns.RR {
	rrsets := make(map[RRsetKey][]dns.RR)
	for _, record := range master.records {
		key := rrsetKey(record.rr)
		rrsets[key] = append(rrsets[key], record.rr)
	}
	return rrsets
}

func containsDynamicRR(records []dns.RR, candidate dns.RR) bool {
	return slices.ContainsFunc(records, func(rr dns.RR) bool { return dns.IsDuplicate(rr, candidate) })
}

func equalDynamicRRset(before, after []dns.RR) bool {
	if len(before) != len(after) {
		return false
	}
	if len(before) == 0 {
		return true
	}
	if before[0].Header().Ttl != after[0].Header().Ttl {
		return false
	}
	for _, rr := range before {
		if !containsDynamicRR(after, rr) {
			return false
		}
	}
	return true
}

func (u *dynamicUpdate) validateCandidate(master *MasterFile) error {
	keys := make(map[RRsetKey]bool, len(u.edits))
	for _, edit := range u.edits {
		keys[edit.key] = true
	}
	candidate := make([]masterRecord, 0, len(master.records))
	for _, record := range master.records {
		if !keys[rrsetKey(record.rr)] {
			candidate = append(candidate, record)
		}
	}
	for _, edit := range u.edits {
		for _, rr := range edit.after {
			candidate = append(candidate, masterRecord{rr: rr})
		}
	}
	if len(candidate) > masterRecordLimit {
		return ErrMasterLimit
	}
	return validateMasterRecords(master.id, "", candidate)
}

func (u *dynamicUpdate) diff() DraftDiff {
	var before, after strings.Builder
	for _, edit := range u.edits {
		for _, record := range edit.before {
			before.WriteString(record.String())
			before.WriteByte('\n')
		}
		for _, record := range edit.after {
			after.WriteString(record.String())
			after.WriteByte('\n')
		}
	}
	file := draftFile{before: before.String(), after: after.String(), replacements: []masterReplacement{
		{textSpan: textSpan{0, before.Len()}, text: after.String()},
	}}
	return file.diff("", draftPreviewLimit)
}

type preparedDynamicUpdate struct {
	target       dynamicZone
	msg          *dns.Msg
	serial       uint32
	servedSerial uint32
}

func (b *Instance) prepareDynamicUpdate(ctx context.Context, draft *Draft) (preparedDynamicUpdate, DraftValidation, error) {
	var prepared preparedDynamicUpdate
	var validation DraftValidation
	update := draft.dnsUpdate
	if len(update.edits) == 0 {
		return prepared, validation, nil
	}
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return prepared, validation, draftBaseError(err)
	}
	// The lookup and the revision check must cover the same credential and
	// policy, including when the referenced TSIG file was just replaced.
	for _, base := range draft.bases {
		file := scan.files[base.Path]
		if file == nil || sha256.Sum256([]byte(file.text)) != base.Digest {
			return prepared, validation, ErrDraftConflict
		}
	}
	if !slices.Equal(draft.baseConfigPaths, configPaths(scan.main, scan.directory, scan.includes)) {
		return prepared, validation, ErrDraftConflict
	}
	inventory, err := scan.inventory(ctx)
	if err != nil {
		return prepared, validation, err
	}
	zone, ok := inventory.dynamicPrimary(update.id)
	if !ok {
		return prepared, validation, ErrDraftConflict
	}
	target, err := b.dynamicZone(scan, inventory, zone)
	if err != nil {
		return prepared, validation, err
	}
	snapshot, err := b.dynamicSnapshot(ctx, target)
	validation.Checks = append(validation.Checks, DraftCheck{Command: "DNS AXFR", Zone: update.id, Passed: err == nil})
	if err != nil {
		return prepared, validation, err
	}
	master := snapshot.source
	if !update.matches(master, false) {
		return prepared, validation, ErrDraftConflict
	}
	if err := update.validateCandidate(master); err != nil {
		return prepared, validation, errors.Join(ErrDraftConflict, err)
	}
	soa := apexSOAs(master)[0].rr.(*dns.SOA)
	msg := update.message(target.class, soa)
	target.sign(msg)
	wire, _, err := dns.TsigGenerate(msg.Copy(), target.secret, "", false)
	if err != nil || len(wire) > dns.MaxMsgSize {
		return prepared, validation, ErrDraftLimit
	}
	validation.Checks = append(validation.Checks, DraftCheck{Command: "DNS UPDATE", Zone: update.id, Passed: true})
	return preparedDynamicUpdate{target: target, msg: msg, serial: soa.Serial, servedSerial: *snapshot.served.SOASerial()}, validation, nil
}

func (u *dynamicUpdate) matches(master *MasterFile, applied bool) bool {
	current := dynamicRRsets(master)
	for _, edit := range u.edits {
		want := edit.before
		if applied {
			want = edit.after
		}
		if !equalDynamicRRset(current[edit.key], want) {
			return false
		}
	}
	return true
}

func copyDynamicRecords(records []dns.RR) []dns.RR {
	copies := make([]dns.RR, len(records))
	for i, rr := range records {
		copies[i] = dns.Copy(rr)
	}
	return copies
}

func (u *dynamicUpdate) message(class uint16, soa *dns.SOA) *dns.Msg {
	msg := new(dns.Msg).SetUpdate(u.id.Name)
	msg.Question[0].Qclass = class
	msg.Compress = true
	// RFC 2136 equality prerequisites do not compare TTLs. The current SOA
	// also guards changes between the TTL preflight and server processing.
	msg.Used([]dns.RR{dns.Copy(soa)})

	for _, edit := range u.edits {
		if len(edit.before) == 0 {
			msg.RRsetNotUsed([]dns.RR{edit.after[0]})
		} else {
			msg.Used(copyDynamicRecords(edit.before))
		}
		if !u.apexNS(edit) && len(edit.before) != 0 {
			msg.RemoveRRset(edit.before[:1])
		}
	}
	// Remove ordinary sets first so transitions to or from CNAME work.
	for _, edit := range u.edits {
		msg.Insert(copyDynamicRecords(edit.after))
		if u.apexNS(edit) {
			// RFC 2136 protects the last apex nameserver from removal.
			// Add the replacement before deleting obsolete members.
			for _, old := range edit.before {
				if !containsDynamicRR(edit.after, old) {
					msg.Remove([]dns.RR{dns.Copy(old)})
				}
			}
		}
	}
	return msg
}

func (u *dynamicUpdate) apexNS(edit dynamicRRsetEdit) bool {
	return edit.key.Type == dns.TypeNS && edit.key.Owner == u.id.Name
}

func (b *Instance) activateDynamicDraft(ctx context.Context, draft *Draft) (DraftApplication, error) {
	var result DraftApplication
	prepared, validation, err := b.prepareDynamicUpdate(ctx, draft)
	result.Validation = validation
	if err != nil || prepared.msg == nil {
		return result, err
	}
	if err := b.verifyDraftBases(ctx, draft); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	target, msg := prepared.target, prepared.msg
	client := dns.Client{Net: "tcp", Dialer: target.dialer(), TsigSecret: target.secrets(), Timeout: dynamicExchangeTimeout}
	answer, _, err := client.ExchangeContext(ctx, msg, target.target.Address.String())
	if err == nil && target.updateReply(msg, answer) {
		switch answer.Rcode {
		case dns.RcodeSuccess:
		case dns.RcodeNXRrset, dns.RcodeYXRrset, dns.RcodeNameError, dns.RcodeYXDomain:
			return result, ErrDraftConflict
		default:
			return result, ErrDynamicRejected
		}
	}

	// A lost reply can follow a committed update. Keep the instance lock and
	// observe the result even if the request context has since expired.
	serial, err := b.verifyDynamicPublication(context.WithoutCancel(ctx), draft.dnsUpdate, prepared)
	if err != nil {
		return result, err
	}
	result.DNSUpdate = &DraftDNSUpdateResult{Zone: draft.dnsUpdate.id, Serial: serial}
	return result, nil
}

func (b *Instance) verifyDynamicPublication(ctx context.Context, update *dynamicUpdate, prepared preparedDynamicUpdate) (*uint32, error) {
	ctx, cancel := context.WithTimeout(ctx, dynamicSnapshotTimeout)
	defer cancel()
	for {
		observed, err := b.dynamicSnapshot(ctx, prepared.target)
		if err == nil && serialAfter(*observed.source.SOASerial(), prepared.serial) && update.matches(observed.source, true) {
			published := observed.served.SOASerial()
			if serialAfter(*published, prepared.servedSerial) && update.matches(observed.served, true) {
				return published, nil
			}
		}
		if !prepared.target.zone.InlineSigning || !waitActivationProbe(ctx) {
			return nil, ErrDynamicUnconfirmed
		}
	}
}

func (z dynamicZone) updateReply(request, response *dns.Msg) bool {
	if response == nil {
		return false
	}
	tsig := response.IsTsig()
	return response.Response && response.Opcode == dns.OpcodeUpdate && !response.Truncated &&
		(len(response.Question) == 0 || slices.Equal(request.Question, response.Question)) &&
		tsig != nil && tsig.Error == dns.RcodeSuccess && tsig.Hdr.Name == z.key && tsig.Algorithm == z.algo
}
