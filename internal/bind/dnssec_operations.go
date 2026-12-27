package bind

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dlukt/namedzone"
)

type DNSSECOperation string

const (
	DNSSECRollover    DNSSECOperation = "rollover"
	DNSSECDSPublished DNSSECOperation = "ds-published"
	DNSSECDSWithdrawn DNSSECOperation = "ds-withdrawn"
	DNSSECStep        DNSSECOperation = "step"
	DNSSECLoadKeys    DNSSECOperation = "loadkeys"
)

var (
	ErrDNSSECOperationsUnavailable = errors.New("the installed BIND release does not provide the requested DNSSEC operation")
	ErrDNSSECOperationManual       = errors.New("the zone's active DNSSEC policy must be configured in manual mode")
	ErrDNSSECOperationChanged      = errors.New("the observed DNSSEC policy or eligible key has changed")
	ErrDNSSECOperationRejected     = errors.New("BIND rejected the DNSSEC operation")
	ErrDNSSECOperationUnconfirmed  = errors.New("BIND did not confirm the DNSSEC operation")
)

type DNSSECKeyID struct {
	Tag       uint16
	Algorithm uint8
}

func (id DNSSECKeyID) String() string {
	return fmt.Sprintf("%d/%d", id.Tag, id.Algorithm)
}

func (key DNSSECKeyState) ID() DNSSECKeyID {
	return DNSSECKeyID{Tag: key.Tag, Algorithm: key.algorithmID()}
}

type DNSSECOperationOption struct {
	Action DNSSECOperation
	Keys   []DNSSECKeyState
}

func (action DNSSECOperation) NeedsKey() bool {
	return action == DNSSECRollover || action == DNSSECDSPublished || action == DNSSECDSWithdrawn
}

// Match the RNDC client syntax and keep execution to the checked BIND series.
// In particular, selection by algorithm is required even if a key tag is unique now.
func (b *Instance) supportedDNSSECOperations(ctx context.Context) ([]DNSSECOperation, error) {
	version, err := b.Version(ctx)
	if err != nil || !strings.HasPrefix(version, "9.20.") {
		return nil, errors.Join(ErrDNSSECOperationsUnavailable, err)
	}
	help, err := b.rndcHelp(ctx)
	if err != nil {
		return nil, errors.Join(ErrDNSSECOperationsUnavailable, err)
	}
	var actions []DNSSECOperation
	for line := range strings.SplitSeq(help, "\n") {
		if !strings.HasPrefix(line, "  ") || !strings.HasSuffix(line, " zone [class [view]]") {
			continue
		}
		switch strings.TrimSpace(line) {
		case "dnssec -rollover -key id [-alg algorithm] [-when time] zone [class [view]]":
			actions = append(actions, DNSSECRollover)
		case "dnssec -checkds [-key id [-alg algorithm]] [-when time] (published|withdrawn) zone [class [view]]":
			actions = append(actions, DNSSECDSPublished, DNSSECDSWithdrawn)
		case "dnssec -step zone [class [view]]":
			actions = append(actions, DNSSECStep)
		case "loadkeys zone [class [view]]":
			actions = append(actions, DNSSECLoadKeys)
		}
	}
	if len(actions) == 0 {
		return nil, ErrDNSSECOperationsUnavailable
	}
	return actions, nil
}

func (b *Instance) DNSSECOperationOptions(ctx context.Context, zone Zone, status DNSSECPolicyStatus) ([]DNSSECOperationOption, error) {
	if !zone.SupportsDNSSECStatus() || zone.InView != nil {
		return nil, ErrDNSSECZone
	}
	if status.Policy == "" {
		return nil, ErrDNSSECNoPolicy
	}
	if _, err := rndcZoneArguments(zone.ID); err != nil {
		return nil, err
	}
	actions, err := b.supportedDNSSECOperations(ctx)
	if err != nil {
		return nil, err
	}
	var options []DNSSECOperationOption
	for _, action := range actions {
		keys, err := dnssecOperationKeys(zone, status, action)
		if err == nil && (!action.NeedsKey() || len(keys) > 0) {
			options = append(options, DNSSECOperationOption{Action: action, Keys: keys})
		}
	}
	return options, nil
}

func dnssecOperationKeys(zone Zone, status DNSSECPolicyStatus, action DNSSECOperation) ([]DNSSECKeyState, error) {
	if action == DNSSECStep && zone.dnssecManualPolicy != status.Policy {
		return nil, ErrDNSSECOperationManual
	}
	if !action.NeedsKey() {
		return nil, nil
	}
	// BIND's rollover option parser interprets a leading hyphen as a flag.
	if action == DNSSECRollover && strings.HasPrefix(zone.ID.Name, "-") {
		return nil, ErrZoneStatusTarget
	}
	counts := make(map[DNSSECKeyID]int, len(status.Keys))
	for _, key := range status.Keys {
		counts[key.ID()]++
	}
	var eligible []DNSSECKeyState
	for _, key := range status.Keys {
		if id := key.ID(); id.Algorithm != 0 && counts[id] == 1 && key.allowsDNSSECOperation(action) {
			eligible = append(eligible, key)
		}
	}
	return eligible, nil
}

func (key DNSSECKeyState) allowsDNSSECOperation(action DNSSECOperation) bool {
	published := key.Published != nil && *key.Published
	delegationKey := key.Role == "KSK" || key.Role == "CSK"
	switch action {
	case DNSSECRollover:
		active := key.ZoneSigning != nil && *key.ZoneSigning || key.Role == "KSK" && key.KeySigning != nil && *key.KeySigning
		return published && active && key.Goal == "omnipresent" && key.Rollover != "due"
	case DNSSECDSPublished:
		// An unconfirmed DS can already be in the rumoured state.
		return delegationKey && published && key.Goal == "omnipresent" && (key.DSState == "hidden" || key.DSState == "rumoured")
	case DNSSECDSWithdrawn:
		// BIND waits in the unretentive state for confirmation from the parent.
		return delegationKey && key.Goal == "hidden" && key.DSState == "unretentive"
	default:
		return false
	}
}

// ControlDNSSEC re-resolves the declaration and observed key under the same
// lock as configuration activation. The caller authorizes the canonical ID.
func (b *Instance) ControlDNSSEC(ctx context.Context, id ZoneID, kind namedzone.ZoneType, policy string, action DNSSECOperation, key DNSSECKeyID) (ZoneID, error) {
	args, err := rndcZoneArguments(id)
	if err != nil {
		return ZoneID{}, err
	}
	var resolved ZoneID
	err = b.withOperationLock(ctx, func(ctx context.Context) error {
		inventory, err := b.Inventory(ctx)
		if err != nil {
			return err
		}
		zones := slices.DeleteFunc(inventory.FindZones(id), func(zone Zone) bool { return zone.Type != kind })
		if len(zones) != 1 {
			return ErrZoneNotFound
		}
		zone := zones[0]
		resolved = zone.ID
		if !zone.SupportsDNSSECStatus() || zone.InView != nil {
			return ErrDNSSECZone
		}
		if _, err := b.ZoneStatus(ctx, zone); err != nil {
			return err
		}
		status, err := b.DNSSECKeyStatus(ctx, zone)
		if err != nil {
			return err
		}
		if status.Policy != policy {
			return ErrDNSSECOperationChanged
		}
		actions, err := b.supportedDNSSECOperations(ctx)
		if err != nil {
			return err
		}
		if !slices.Contains(actions, action) {
			return ErrDNSSECOperationsUnavailable
		}
		keys, err := dnssecOperationKeys(zone, status, action)
		if err != nil {
			return err
		}
		if action.NeedsKey() && !slices.ContainsFunc(keys, func(observed DNSSECKeyState) bool { return observed.ID() == key }) {
			return ErrDNSSECOperationChanged
		}
		return b.runDNSSECOperation(ctx, action, key, args)
	})
	return resolved, err
}

func (b *Instance) runDNSSECOperation(ctx context.Context, action DNSSECOperation, key DNSSECKeyID, zoneArgs []string) error {
	keyArgs := []string{"-key", fmt.Sprint(key.Tag), "-alg", fmt.Sprint(key.Algorithm)}
	var args []string
	var acknowledgement string
	switch action {
	case DNSSECRollover:
		args = append([]string{"dnssec", "-rollover"}, keyArgs...)
		acknowledgement = fmt.Sprintf("Key %d: Rollover scheduled on ", key.Tag)
	case DNSSECDSPublished, DNSSECDSWithdrawn:
		state := "published"
		if action == DNSSECDSWithdrawn {
			state = "withdrawn"
		}
		args = append([]string{"dnssec", "-checkds"}, keyArgs...)
		args = append(args, state)
		acknowledgement = fmt.Sprintf("KSK %d: Marked DS as %s since ", key.Tag, state)
	case DNSSECStep:
		args = []string{"dnssec", "-step"}
	case DNSSECLoadKeys:
		args = []string{"loadkeys"}
	default:
		return ErrDNSSECOperationsUnavailable
	}

	result, err := b.captureRNDC(ctx, append(args, zoneArgs...)...)
	output := strings.TrimSpace(result.stdout)
	if output == "Zone does not have dnssec-policy" {
		return ErrDNSSECNoPolicy
	}
	if strings.HasPrefix(output, "Error executing ") || strings.HasPrefix(output, "Error: ") ||
		strings.HasPrefix(result.stderr, "rndc: 'dnssec' failed:") || strings.HasPrefix(result.stderr, "rndc: 'loadkeys' failed:") {
		return ErrDNSSECOperationRejected
	}
	if err != nil {
		return ErrDNSSECOperationUnconfirmed
	}
	if acknowledgement == "" && output == "" {
		return nil
	}
	if timestamp, found := strings.CutPrefix(output, acknowledgement); acknowledgement != "" && found &&
		timestamp != "" && !strings.ContainsRune(timestamp, '\n') {
		return nil
	}
	return ErrDNSSECOperationUnconfirmed
}
