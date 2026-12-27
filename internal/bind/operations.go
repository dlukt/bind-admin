package bind

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// OperationTimeout bounds waiting for the instance lock and completing a standalone action.
const OperationTimeout = 30 * time.Second

var (
	ErrOperationInput   = errors.New("invalid BIND operation input")
	ErrCacheUnavailable = errors.New("cache operation is unavailable on the configured control channel")
	ErrCacheView        = errors.New("cache view must have a unique configured name")
)

// OperationTargets contains selectable targets from the configured instance.
type OperationTargets struct {
	ReloadZones []ZoneID
	CacheViews  []string
	DNS         []DNSViewTarget
}

func (b *Instance) OperationTargets(ctx context.Context) (OperationTargets, error) {
	inv, err := b.Inventory(ctx)
	if err != nil {
		return OperationTargets{}, err
	}
	var result OperationTargets
	for _, zone := range inv.Zones {
		if zone.IsStaticPrimary() && loadsMaster(zone) {
			if _, err := rndcZoneArguments(zone.ID); err == nil {
				result.ReloadZones = append(result.ReloadZones, zone.ID)
			}
		}
	}
	for _, view := range inv.Views {
		if _, err := cacheViewArgument(inv, view.Name); err == nil {
			result.CacheViews = append(result.CacheViews, view.Name)
		}
		if target, err := b.diagnosticTarget(view); err == nil {
			result.DNS = append(result.DNS, target)
		}
	}
	return result, nil
}

// CheckConfiguration validates the files on disk through the same private
// workspace and BIND configuration checks as a draft.
func (b *Instance) CheckConfiguration(ctx context.Context) (DraftValidation, error) {
	return b.checkConfigurationForOperation(ctx, false)
}

// Reconfigure checks the configuration before requesting and observing the reload.
func (b *Instance) Reconfigure(ctx context.Context) (DraftValidation, error) {
	return b.checkConfigurationForOperation(ctx, true)
}

func (b *Instance) checkConfigurationForOperation(ctx context.Context, reconfigure bool) (DraftValidation, error) {
	var validation DraftValidation
	err := b.withOperationLock(ctx, func(ctx context.Context) error {
		var err error
		validation, err = b.validateConfiguration(ctx, nil)
		if err != nil {
			return err
		}
		if !validation.Passed() {
			return ErrDraftValidation
		}
		if reconfigure {
			return b.reconfigure(ctx)
		}
		return nil
	})
	return validation, err
}

// ReloadResult describes the checked masterfile and the serial reported by the
// running daemon for the selected zone.
type ReloadResult struct {
	Zone       ZoneID
	Validation DraftValidation
	Serial     *uint32
}

func (b *Instance) ReloadPrimary(ctx context.Context, id ZoneID) (ReloadResult, error) {
	var result ReloadResult
	if _, err := rndcZoneArguments(id); err != nil {
		return result, ErrOperationInput
	}
	err := b.withOperationLock(ctx, func(ctx context.Context) error {
		inv, err := b.Inventory(ctx)
		if err != nil {
			return err
		}
		zone, err := inv.staticPrimary(id)
		if err != nil {
			return err
		}
		if !loadsMaster(zone) {
			return ErrNotStaticPrimary
		}
		result.Zone = zone.ID
		check, serial, err := b.checkPrimaryFile(ctx, inv, zone)
		if check.Command != "" {
			result.Validation.Checks = []DraftCheck{check}
		}
		if err != nil {
			return err
		}
		if err := b.reloadZone(ctx, id); err != nil {
			return err
		}
		result.Serial, err = b.waitPrimarySerial(ctx, zone, serial)
		return err
	})
	return result, err
}

func (b *Instance) checkPrimaryFile(ctx context.Context, inv *Inventory, zone Zone) (check DraftCheck, serial uint32, err error) {
	workspace, err := openCandidateWorkspace(b.cfg.StateDir, newCandidateInputs(b, nil))
	if err != nil {
		return check, 0, err
	}
	defer func() { err = errors.Join(err, workspace.close()) }()
	candidate, err := workspace.stageZone(ctx, inv.WorkingDirectory, zone)
	if err != nil {
		return check, 0, err
	}
	check, output, err := b.checkCandidateZone(ctx, workspace, inv.WorkingDirectory, candidate)
	if err != nil {
		return check, 0, err
	}
	if !check.Passed {
		return check, 0, ErrDraftValidation
	}
	for line := range strings.SplitSeq(output.stdout, "\n") {
		if _, value, ok := strings.Cut(line, ": loaded serial "); strings.HasPrefix(line, "zone ") && ok {
			if parsed := statusNumber(value); parsed != nil {
				return check, *parsed, nil
			}
		}
	}
	return check, 0, ErrStatusOutput
}

func (b *Instance) waitPrimarySerial(ctx context.Context, zone Zone, expected uint32) (*uint32, error) {
	probe, cancel := context.WithTimeout(ctx, activationProbeTimeout)
	defer cancel()
	var serial *uint32
	var probeErr error
	for {
		status, err := b.ZoneStatus(probe, zone)
		if err == nil {
			serial, probeErr = new(status.Serial), ErrDraftLiveState
			if status.Serial == expected {
				return serial, nil
			}
		} else if probeErr == nil {
			probeErr = err
		}
		if !waitActivationProbe(probe) {
			return serial, probeErr
		}
	}
}

// Standalone operations share the file installation lock. They must not
// reload BIND in the middle of an installation or during pending recovery.
func (b *Instance) withOperationLock(ctx context.Context, action func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, OperationTimeout)
	defer cancel()
	state, err := b.openFileTransactionState(true)
	if err != nil {
		return err
	}
	defer state.Close()
	lock, err := lockFileTransactions(ctx, state)
	if err != nil {
		return err
	}
	defer lock.Close()
	pending, err := readPendingFileTransaction(state)
	if pending != nil || err != nil {
		return errors.Join(ErrFileTransactionPending, err)
	}
	return action(ctx)
}

type CacheAction string

const (
	FlushCache     CacheAction = "flush"
	FlushCacheName CacheAction = "flushname"
	FlushCacheTree CacheAction = "flushtree"
)

// CacheActions projects only supported, view-scoped commands from the local
// RNDC release's help. The daemon still checks permissions and support.
func (b *Instance) CacheActions(ctx context.Context) ([]CacheAction, error) {
	help, err := b.rndcHelp(ctx)
	if err != nil {
		return nil, err
	}
	var actions []CacheAction
	for line := range strings.SplitSeq(help, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(line, "  ") {
			continue
		}
		action := CacheAction(fields[0])
		switch action {
		case FlushCache:
			if fields[1] == "[view]" {
				actions = append(actions, action)
			}
		case FlushCacheName, FlushCacheTree:
			if len(fields) >= 3 && fields[1] == "name" && fields[2] == "[view]" {
				actions = append(actions, action)
			}
		}
	}
	return actions, nil
}

func (b *Instance) Flush(ctx context.Context, action CacheAction, view, name string) (string, error) {
	args := []string{string(action)}
	switch action {
	case FlushCache:
		if name != "" {
			return "", ErrOperationInput
		}
	case FlushCacheName, FlushCacheTree:
		var err error
		name, err = operationDNSName(name)
		// BIND treats the root as a whole-cache flush, even for flushname.
		if err != nil || name == "." || strings.ContainsRune(name, '"') {
			return "", ErrOperationInput
		}
		args = append(args, name)
	default:
		return "", ErrOperationInput
	}
	if !validPath(view) || len(view) > 1024 || !utf8.ValidString(view) {
		return "", ErrOperationInput
	}
	err := b.withOperationLock(ctx, func(ctx context.Context) error {
		inv, err := b.Inventory(ctx)
		if err != nil {
			return err
		}
		argument, err := cacheViewArgument(inv, view)
		if err != nil {
			return err
		}
		actions, err := b.CacheActions(ctx)
		if err != nil || !slices.Contains(actions, action) {
			return errors.Join(ErrCacheUnavailable, err)
		}
		_, err = b.runRNDC(ctx, append(args, argument)...)
		return err
	})
	return name, err
}

func cacheViewArgument(inv *Inventory, name string) (string, error) {
	argument, ok := statusViewArgument(name)
	// The cache commands ignore class and match view names case-insensitively.
	if !ok || strings.EqualFold(name, "_bind") || !slices.ContainsFunc(inv.Views, func(view View) bool { return view.Name == name }) {
		return "", ErrCacheView
	}
	matches := 0
	for _, view := range inv.Views {
		if strings.EqualFold(view.Name, name) {
			matches++
		}
	}
	if matches != 1 {
		return "", ErrCacheView
	}
	return argument, nil
}

func operationDNSName(name string) (string, error) {
	if len(name) > 1024 || !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) {
		return "", ErrOperationInput
	}
	canonical, err := canonicalZoneName(name)
	if err != nil {
		return "", ErrOperationInput
	}
	return canonical, nil
}
