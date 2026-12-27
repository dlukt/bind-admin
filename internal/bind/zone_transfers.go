package bind

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/dlukt/namedzone"
)

type ZoneTransferAction string

const (
	NotifyZone     ZoneTransferAction = "notify"
	RefreshZone    ZoneTransferAction = "refresh"
	RetransferZone ZoneTransferAction = "retransfer"
	ReloadZone     ZoneTransferAction = "reload"
)

var (
	ErrTransferIneligible = errors.New("transfer action is not available for this zone")
	ErrTransferVersion    = errors.New("transfer actions require a supported BIND version")
)

// ZoneTransferActions uses the observed zonestatus result for the given zone.
// An unloaded transfer-backed zone can request its first transfer.
func (b *Instance) ZoneTransferActions(ctx context.Context, zone Zone, statusErr error) ([]ZoneTransferAction, error) {
	var actions []ZoneTransferAction
	switch zone.Type {
	case namedzone.ZonePrimary, namedzone.ZoneSecondary, namedzone.ZoneMirror:
		if zoneSendsNotify(zone) {
			actions = append(actions, NotifyZone)
		}
		if zone.mayBeUnloaded() {
			actions = append(actions, RefreshZone, RetransferZone)
		}
	case namedzone.ZoneStub:
		actions = append(actions, RefreshZone, RetransferZone)
	case namedzone.ZoneRedirect:
		if zone.redirectTransfers() {
			actions = append(actions, RetransferZone)
		} else if zone.MasterFile != nil {
			actions = append(actions, ReloadZone)
		}
	}
	if len(actions) == 0 {
		return nil, nil
	}
	if statusErr != nil {
		if (!zone.mayBeUnloaded() && !slices.Contains(actions, ReloadZone)) || !errors.Is(statusErr, ErrZoneUnloaded) {
			return nil, statusErr
		}
		actions = slices.DeleteFunc(actions, func(a ZoneTransferAction) bool { return a == NotifyZone })
	}
	version, err := b.Version(ctx)
	if err != nil || !strings.HasPrefix(version, "9.20.") {
		return nil, ErrTransferVersion
	}
	return actions, nil
}

func zoneSendsNotify(zone Zone) bool {
	option, err := zone.EffectiveOptions.single("notify")
	if err != nil {
		return false
	}
	value := "yes"
	if option != nil {
		value, err = option.statement.word()
		if err != nil {
			return false
		}
	}
	value = strings.ToLower(value)
	if zone.Type == namedzone.ZoneMirror && value != "no" && value != "false" && value != "0" {
		value = "explicit"
	}
	switch value {
	case "yes", "true", "1":
		return true
	case "primary-only", "master-only":
		return zone.Type == namedzone.ZonePrimary
	case "explicit":
		servers, reference := zone.EffectiveOptions.endpoints("also-notify")
		return len(servers) != 0 || reference != ""
	default:
		return false
	}
}

// ControlZoneTransfer queues one bounded RNDC operation. Acceptance means
// BIND received the request, while the status log reports eventual results.
func (b *Instance) ControlZoneTransfer(ctx context.Context, id ZoneID, kind namedzone.ZoneType, action ZoneTransferAction) (ZoneID, error) {
	args, err := rndcZoneArgumentsForType(id, kind)
	if err != nil {
		return ZoneID{}, err
	}
	state, err := b.openFileTransactionState(true)
	if err != nil {
		return ZoneID{}, err
	}
	defer state.Close()
	lock, err := lockFileTransactions(ctx, state)
	if err != nil {
		return ZoneID{}, err
	}
	defer lock.Close()
	pending, err := readPendingFileTransaction(state)
	if err != nil {
		return ZoneID{}, err
	}
	if pending != nil {
		return ZoneID{}, ErrFileTransactionPending
	}
	inventory, err := b.Inventory(ctx)
	if err != nil {
		return ZoneID{}, err
	}
	zones := inventory.FindZones(id)
	zones = slices.DeleteFunc(zones, func(zone Zone) bool { return zone.Type != kind })
	if len(zones) != 1 {
		return ZoneID{}, ErrZoneNotFound
	}
	zone := zones[0]
	_, statusErr := b.ZoneStatus(ctx, zone)
	actions, err := b.ZoneTransferActions(ctx, zone, statusErr)
	if err != nil {
		return zone.ID, err
	}
	if !slices.Contains(actions, action) {
		return zone.ID, ErrTransferIneligible
	}
	_, err = b.runRNDC(ctx, append([]string{string(action)}, args...)...)
	return zone.ID, err
}
