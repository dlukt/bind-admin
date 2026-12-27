package bind

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/dlukt/namedzone"
	"github.com/miekg/dns"
)

const activationStarted = "activation-started"

// DraftRecovery locates the protected restoration images and identifies
// the commands an operator needs to verify before archiving the transaction.
type DraftRecovery struct {
	Directory   string
	Files       []DraftRecoveryFile
	Reconfigure bool
	Reload      []ZoneID
	Zones       []DraftRecoveryZone
	Failure     *DraftActivationError
}

type DraftRecoveryFile struct {
	Path            string
	RestoreImage    string
	Remove          bool
	OriginalDigest  string
	CandidateDigest string
	RestoreDigest   string
}

type DraftRecoveryZone struct {
	Zone             ZoneID
	Kind             namedzone.ZoneType
	OriginalSerial   *uint32
	CandidateSerial  *uint32
	RestoreSerial    *uint32
	OriginallyAbsent bool
}

func activationResult(record *FileTransaction) *DraftActivation {
	result := &DraftActivation{FileState: "unknown"}
	if record.Activation != nil {
		for _, zone := range record.Activation.Zones {
			result.Before = append(result.Before, zone.Initial)
		}
	}
	return result
}

func (b *Instance) activateInstalledDraft(ctx context.Context, state *os.Root, record *FileTransaction, installErr error) (*DraftActivation, error) {
	result := activationResult(record)
	plan := record.Activation
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), activationTimeout)
	defer cancel()
	err := installErr
	switch {
	case err != nil:
		err = &DraftActivationError{Operation: "install-files", Err: err}
	default:
		result.FileState = "candidate"
		err = b.verifyActivationFiles(ctx, record, nil)
		if err == nil {
			if err = markActivationStarted(state); err != nil {
				err = &DraftActivationError{Operation: "record-activation", Err: err}
			} else {
				result.Attempted, err = b.runDraftActivation(ctx, plan.Reconfigure, plan.Reload, plan.Zones)
			}
		}
		if err == nil {
			err = b.verifyActivationFiles(ctx, record, nil)
		}
	}
	if err == nil {
		if err = archiveFileTransaction(state, record.ID); err != nil {
			result.Outcome = "active"
			return result, errors.Join(ErrFileTransactionPending, err)
		}
		result.Outcome = "active"
		return result, nil
	}
	errors.As(err, &result.Failure)
	recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), activationTimeout)
	defer stop()
	if len(result.Attempted) == 0 {
		probe, cancel := context.WithTimeout(recovery, activationProbeTimeout)
		result.Attempted, _ = b.checkDraftActivation(probe, plan.Zones)
		cancel()
	}
	recoveryErr := b.recoverActivationLocked(recovery, state, record, result)
	return result, errors.Join(ErrDraftActivation, err, recoveryErr)
}

func markActivationStarted(state *os.Root) error {
	pending, err := state.OpenRoot(pendingTransaction)
	if err != nil {
		return err
	}
	defer pending.Close()
	file, err := pending.OpenFile(activationStarted, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	return syncDirectory(pending)
}

// RecoverDraftActivation rolls back an interrupted activation at startup.
// The same operation can be retried after an operator restores access.
func (b *Instance) RecoverDraftActivation(ctx context.Context) (DraftApplication, error) {
	var result DraftApplication
	state, err := b.openFileTransactionState(false)
	if errors.Is(err, fs.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	defer state.Close()
	lock, err := lockFileTransactions(ctx, state)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	record, err := readPendingFileTransaction(state)
	if err != nil || record == nil {
		return result, err
	}
	result.TransactionID = record.ID
	result.Activation = activationResult(record)
	return result, b.recoverActivationLocked(ctx, state, record, result.Activation)
}

func (b *Instance) recoverActivationLocked(ctx context.Context, state *os.Root, record *FileTransaction, result *DraftActivation) error {
	result.Outcome = "manual"
	pending, err := state.OpenRoot(pendingTransaction)
	if err != nil {
		return errors.Join(ErrDraftRecovery, err)
	}
	defer pending.Close()
	restoration, err := b.restoreActivation(ctx, pending, record, result)
	if err == nil {
		err = archiveFileTransaction(state, record.ID)
	}
	if err != nil {
		result.Recovery = b.manualDraftRecovery(record, restoration)
		if !errors.As(err, &result.Recovery.Failure) {
			result.Recovery.Failure = &DraftActivationError{Operation: "restore-files", Err: err}
		}
		return errors.Join(ErrDraftRecovery, ErrFileTransactionPending, err)
	}
	result.Outcome = "restored"
	return nil
}

func (b *Instance) restoreActivation(ctx context.Context, pending *os.Root, record *FileTransaction, result *DraftActivation) (*draftRestoration, error) {
	plan := record.Activation
	if plan == nil {
		return nil, &DraftActivationError{Operation: "legacy-transaction", Err: ErrDraftRecovery}
	}
	restoration, err := readDraftRestoration(pending)
	if err != nil {
		return nil, err
	}
	if err := b.verifyActivationInputs(ctx, plan); err != nil {
		return restoration, &DraftActivationError{Operation: "check-files", Err: err}
	}
	if err := b.waitReconfigure(ctx, false); err != nil {
		return restoration, &DraftActivationError{Operation: "read-live-state", Err: err}
	}
	live := make(map[ZoneID]DraftZoneObservation)
	var observations []DraftZoneObservation
	for _, zone := range plan.Zones {
		observation, err := b.observeDraftZone(ctx, zone)
		observations = append(observations, observation)
		if err != nil {
			if len(result.Attempted) == 0 {
				result.Attempted = observations
			}
			return restoration, &DraftActivationError{Operation: "read-live-state", Zone: zone.ID, Err: err}
		}
		if zone.Kind == "" {
			live[zone.ID] = observation
		}
	}
	if len(result.Attempted) == 0 {
		result.Attempted = observations
	}
	if restoration == nil {
		_, err := pending.Lstat(activationStarted)
		started := err == nil
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		restoration, err = prepareDraftRestoration(pending, record, live, started)
		if err != nil {
			return nil, err
		}
	}
	zones := restoration.zones(plan)
	for _, zone := range zones {
		if zone.After == nil || zone.After.SOA == nil {
			continue
		}
		if current := live[zone.ID].LoadedSerial; current != nil &&
			*current != zone.After.SOA.Serial && !serialAfter(zone.After.SOA.Serial, *current) {
			return restoration, &DraftActivationError{Operation: "restoration-serial", Zone: zone.ID, Err: ErrDraftSerialOrder}
		}
	}
	if err := b.restoreDraftFiles(ctx, pending, record, restoration, result); err != nil {
		return restoration, err
	}
	if err := b.verifyActivationFiles(ctx, record, restoration); err != nil {
		return restoration, err
	}
	result.Restored, err = b.runDraftActivation(ctx, plan.Reconfigure, plan.RestoreReload, zones)
	if err == nil {
		err = b.verifyActivationFiles(ctx, record, restoration)
	}
	return restoration, err
}

func (b *Instance) manualDraftRecovery(record *FileTransaction, restoration *draftRestoration) *DraftRecovery {
	recovery := &DraftRecovery{Directory: filepath.Join(b.cfg.StateDir, "bind-transactions-"+b.cfg.Unit, pendingTransaction)}
	for _, file := range record.Files {
		if file.Replacement == nil {
			continue
		}
		step := DraftRecoveryFile{Path: file.Path, Remove: file.Before == nil, CandidateDigest: file.Replacement.SHA256}
		if file.Before != nil {
			image := file.Before
			step.OriginalDigest = image.SHA256
			if restoration != nil {
				image = restoration.image(file)
			}
			step.RestoreImage = filepath.Join(recovery.Directory, image.Name)
			step.RestoreDigest = image.SHA256
		}
		recovery.Files = append(recovery.Files, step)
	}
	if plan := record.Activation; plan != nil {
		recovery.Reconfigure, recovery.Reload = plan.Reconfigure, plan.RestoreReload
		for _, zone := range plan.Zones {
			step := DraftRecoveryZone{
				Zone: zone.ID, Kind: zone.Kind, OriginallyAbsent: zone.Before == nil,
				OriginalSerial: activationSerial(zone.Before), CandidateSerial: activationSerial(zone.After),
			}
			if restoration != nil && zone.Kind == "" {
				step.RestoreSerial = restoration.serial(zone.ID)
			}
			recovery.Zones = append(recovery.Zones, step)
		}
	}
	return recovery
}

func activationSerial(image *activationZoneImage) *uint32 {
	if image == nil || image.SOA == nil {
		return nil
	}
	return new(image.SOA.Serial)
}

func (r *draftRestoration) zones(plan *draftActivationPlan) []draftActivationZone {
	zones := make([]draftActivationZone, 0, len(plan.Zones))
	for _, zone := range plan.Zones {
		zone.After = zone.Before
		if serial := r.serial(zone.ID); serial != nil && zone.After != nil && zone.After.SOA != nil {
			image := *zone.Before
			image.SOA = dns.Copy(image.SOA).(*dns.SOA)
			image.SOA.Serial = *serial
			zone.After = &image
		}
		zones = append(zones, zone)
	}
	return zones
}
