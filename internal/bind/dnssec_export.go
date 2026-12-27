package bind

import (
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/miekg/dns"
)

var (
	ErrDNSSECUnsigned = errors.New("BIND has no signed version of the requested zone")
	ErrDNSSECNoDSKeys = errors.New("the running zone has no published, eligible DNSKEYs for DS export")
)

// ExportDS derives SHA-256 DS records from DNSKEYs served by the configured
// authoritative view. It never uses the masterfile or BIND's key directory.
func (b *Instance) ExportDS(ctx context.Context, inventory *Inventory, zone Zone) ([]dns.DS, error) {
	if !zone.SupportsDNSSECStatus() {
		return nil, ErrDNSSECZone
	}
	status, err := b.ZoneStatus(ctx, zone)
	if err != nil {
		return nil, err
	}
	if !status.Signed {
		return nil, ErrDNSSECUnsigned
	}
	serial := status.Serial
	if status.SignedSerial != nil {
		serial = *status.SignedSerial
	} else if status.InlineSigned != nil && *status.InlineSigned {
		return nil, ErrStatusOutput
	}
	view := slices.IndexFunc(inventory.Views, func(view View) bool {
		return view.Name == zone.ID.View && view.Class == zone.ID.Class
	})
	if view == -1 {
		return nil, ErrDraftDNSTarget
	}
	target, err := b.diagnosticTarget(inventory.Views[view])
	if err != nil {
		return nil, err
	}
	class, _ := masterClass(target.Class)
	soa, err := authoritativeApex(ctx, target, zone.ID, class, dns.TypeSOA)
	if err != nil {
		return nil, err
	}
	if len(soa) != 1 || soa[0].(*dns.SOA).Serial != serial {
		return nil, ErrDraftDNSAnswer
	}
	keys, err := authoritativeApex(ctx, target, zone.ID, class, dns.TypeDNSKEY)
	if err != nil {
		return nil, err
	}
	records, err := deriveDS(keys)
	if err != nil {
		return nil, err
	}
	// Policy-managed zones can have the same SOA serial in multiple views.
	// Match each delegation key against the selected RNDC view even when
	// multiple views share some published keys.
	if status.KeyMode == "automatic" {
		policy, err := b.DNSSECKeyStatus(ctx, zone)
		if err != nil {
			return nil, err
		}
		if !matchesPublishedDelegationKeys(policy.Keys, records) {
			return nil, ErrDraftDNSAnswer
		}
	}
	return records, nil
}

func authoritativeApex(ctx context.Context, target DNSViewTarget, id ZoneID, class, rrtype uint16) ([]dns.RR, error) {
	answer, err := queryView(ctx, target, class, id.Name, rrtype)
	if err != nil {
		return nil, err
	}
	if !answer.Authoritative || answer.Rcode != dns.RcodeSuccess {
		return nil, ErrDraftDNSAnswer
	}
	return matchingAnswer(answer, id.Name, class, rrtype), nil
}

func matchesPublishedDelegationKeys(observed []DNSSECKeyState, records []dns.DS) bool {
	for _, record := range records {
		if !slices.ContainsFunc(observed, func(state DNSSECKeyState) bool {
			return state.Published != nil && *state.Published &&
				state.Tag == record.KeyTag && state.algorithmID() == record.Algorithm
		}) {
			return false
		}
	}
	return true
}

func deriveDS(keys []dns.RR) ([]dns.DS, error) {
	var records []dns.DS
	for _, rr := range keys {
		key := rr.(*dns.DNSKEY)
		if key.Flags&(dns.ZONE|dns.SEP|dns.REVOKE) != dns.ZONE|dns.SEP || key.Protocol != 3 ||
			key.Algorithm == 0 || key.PublicKey == "" {
			continue
		}
		ds := key.ToDS(dns.SHA256)
		if ds == nil {
			return nil, ErrDraftDNSAnswer
		}
		ds.Hdr.Name = dns.CanonicalName(ds.Hdr.Name)
		records = append(records, *ds)
	}
	if len(records) == 0 {
		return nil, ErrDNSSECNoDSKeys
	}
	slices.SortFunc(records, compareDS)
	return slices.CompactFunc(records, func(a, b dns.DS) bool { return compareDS(a, b) == 0 }), nil
}

func compareDS(a, b dns.DS) int {
	if order := cmp.Compare(a.KeyTag, b.KeyTag); order != 0 {
		return order
	}
	if order := cmp.Compare(a.Algorithm, b.Algorithm); order != 0 {
		return order
	}
	return cmp.Compare(a.Digest, b.Digest)
}
