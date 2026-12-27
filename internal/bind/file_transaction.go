package bind

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"

	"golang.org/x/sys/unix"
)

var (
	ErrDraftValidation        = errors.New("BIND rejected the draft candidate")
	ErrFileTransactionPending = errors.New("file transaction needs recovery")
)

type DraftApplication struct {
	TransactionID string
	Validation    DraftValidation
	Conflict      *DraftPreview
	Activation    *DraftActivation
	DNSUpdate     *DraftDNSUpdateResult

	conflictDraft *Draft
}

// ConflictDraft is the validated server-side snapshot behind Conflict.
// It can be offered for a fresh confirmation without proposing again against
// potentially different files.
func (a DraftApplication) ConflictDraft() *Draft { return a.conflictDraft }

// ApplyDraft checks and installs the candidate while holding the instance lock.
// A stale draft returns a new preview when the requested edits still apply.
func (b *Instance) ApplyDraft(ctx context.Context, draft *Draft) (DraftApplication, error) {
	return b.applyDraft(ctx, draft, false)
}

// ActivateDraft applies a checked draft through file installation and live
// verification. It holds the instance lock through activation and recovery.
func (b *Instance) ActivateDraft(ctx context.Context, draft *Draft) (DraftApplication, error) {
	return b.applyDraft(ctx, draft, true)
}

func (b *Instance) applyDraft(ctx context.Context, draft *Draft, activate bool) (DraftApplication, error) {
	var result DraftApplication
	if draft == nil || draft.unit != b.cfg.Unit {
		return result, ErrDraftChange
	}
	state, err := b.openFileTransactionState(true)
	if err != nil {
		return result, err
	}
	defer state.Close()
	lock, err := lockFileTransactions(ctx, state)
	if err != nil {
		return result, err
	}
	defer lock.Close()

	result, err = b.applyDraftLocked(ctx, state, draft, activate)
	if result.TransactionID != "" || !errors.Is(err, ErrDraftConflict) {
		return result, err
	}
	// A replacement source is tied to the exact file and masks the user saw.
	// Reopen that editor instead of applying the whole-file text to a new base.
	if draft.preview.ConfigPath != "" {
		return result, err
	}
	current, proposalErr := b.ProposeDraft(ctx, draft.changes...)
	if proposalErr != nil {
		return result, errors.Join(err, proposalErr)
	}
	preview := current.Preview()
	if preview.HasChanges() {
		preview.Validation, proposalErr = b.ValidateDraft(ctx, current)
	}
	result.Conflict = &preview
	if proposalErr == nil && preview.Validation.Passed() {
		result.conflictDraft = current
	}
	return result, errors.Join(err, proposalErr)
}

func (b *Instance) applyDraftLocked(ctx context.Context, state *os.Root, draft *Draft, activate bool) (result DraftApplication, err error) {
	pending, err := readPendingFileTransaction(state)
	if err != nil {
		return result, errors.Join(ErrFileTransactionPending, err)
	}
	if pending != nil {
		return result, fmt.Errorf("%w: %s", ErrFileTransactionPending, pending.ID)
	}
	if draft.dnsUpdate != nil {
		if !activate {
			return result, ErrDynamicDraft
		}
		return b.activateDynamicDraft(ctx, draft)
	}
	if err := b.verifyDraftBases(ctx, draft); err != nil || len(draft.files) == 0 {
		return result, err
	}
	if err := b.verifyDraftSerials(ctx, draft); err != nil {
		return result, err
	}

	result.Validation, err = b.ValidateDraft(ctx, draft)
	if err != nil {
		if baseErr := b.verifyDraftBases(ctx, draft); errors.Is(baseErr, ErrDraftConflict) {
			return result, errors.Join(err, baseErr)
		}
		return result, err
	}
	if !result.Validation.Passed() {
		return result, ErrDraftValidation
	}
	var activation *draftActivationPlan
	if activate {
		activation, err = b.planDraftActivation(ctx, draft)
		if err != nil {
			return result, err
		}
	}
	tx, err := b.prepareFileTransaction(ctx, state, draft, activation)
	if err != nil {
		return result, err
	}
	defer tx.close()
	result.TransactionID = tx.record.ID
	// A crash can occur between a live rename and its directory sync. The
	// manifest and copies must already be durable at that point.
	if err := syncDirectory(state); err != nil {
		return result, errors.Join(ErrFileTransactionPending, err)
	}
	changed, err := b.installDraftFiles(ctx, draft, tx)
	cleanupErr := tx.removeStages()
	if activate && changed {
		result.Activation, err = b.activateInstalledDraft(ctx, state, &tx.record, errors.Join(err, cleanupErr))
		return result, err
	}
	if cleanupErr != nil || (changed && err != nil) {
		return result, errors.Join(ErrFileTransactionPending, err, cleanupErr)
	}
	// Archiving a successful operation or an untouched attempt clears the
	// pending slot atomically. Keep the protected copies for recovery.
	if archiveErr := archiveFileTransaction(state, tx.record.ID); archiveErr != nil {
		return result, errors.Join(ErrFileTransactionPending, err, archiveErr)
	}
	if err != nil {
		result.TransactionID = ""
	}
	return result, err
}

func (b *Instance) verifyDraftBases(ctx context.Context, draft *Draft) error {
	inputs := newCandidateInputs(b, draft)
	clear(inputs.edits)
	if err := inputs.verifyBases(ctx, draft); err != nil {
		return draftBaseError(err)
	}
	// Even identical bytes at a different include target can change which
	// live file must be edited. Check the original include graph as well as
	// the candidate graph checked by ValidateDraft.
	scan, err := b.scanConfigFrom(ctx, inputs.open)
	if err != nil {
		return draftBaseError(err)
	}
	if !slices.Equal(draft.baseConfigPaths, configPaths(scan.main, scan.directory, scan.includes)) {
		return ErrDraftConflict
	}
	if len(draft.files) != 0 {
		inventory, err := scan.inventory(ctx)
		if err != nil {
			return err
		}
		managed := b.signingPaths(inventory)
		for _, edit := range draft.files {
			if managed[edit.Base.Path] {
				return errors.Join(ErrDraftConflict, ErrInlineSigningSource)
			}
		}
	}
	return b.verifyConfigServiceFiles(ctx, draft)
}

func draftBaseError(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrExist) || errors.Is(err, ErrOutsideRoots) ||
		errors.Is(err, errPathType) || errors.Is(err, errSymlinkLimit) {
		return errors.Join(ErrDraftConflict, err)
	}
	return err
}

type preparedFileTransaction struct {
	record  FileTransaction
	targets []draftFileTarget
}

type draftFileTarget struct {
	edit      DraftFileEdit
	directory *os.Root
	stage     string
	staged    bool
	original  *transactionBackup
}

func (b *Instance) prepareFileTransaction(ctx context.Context, state *os.Root, draft *Draft, activation *draftActivationPlan) (*preparedFileTransaction, error) {
	id := "tx-" + rand.Text()
	preparing := ".prepare-" + id
	if err := state.Mkdir(preparing, 0o700); err != nil {
		return nil, err
	}
	tx := &preparedFileTransaction{record: FileTransaction{Version: transactionVersion, ID: id, Activation: activation}}
	published := false
	defer func() {
		if !published {
			tx.close()
			_ = state.RemoveAll(preparing)
		}
	}()
	recovery, err := state.OpenRoot(preparing)
	if err != nil {
		return nil, err
	}
	defer recovery.Close()

	// Install new masterfiles before publishing configuration that can
	// reference them. Keep the original order within each group.
	edits := draft.CandidateFiles()
	sort.SliceStable(edits, func(i, j int) bool { return !edits[i].Base.Exists && edits[j].Base.Exists })
	edited := make(map[string]bool, len(edits))
	for _, edit := range edits {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		base, err := b.resolveDraftBase(edit.Base)
		if err != nil {
			return nil, err
		}
		dir, err := b.openZoneWriteDir(base)
		if err != nil {
			return nil, draftBaseError(err)
		}
		index := strconv.Itoa(len(tx.record.Files) + 1)
		stage := ".bind-admin-" + id + "-" + index
		tx.targets = append(tx.targets, draftFileTarget{edit: edit, directory: dir, stage: stage})
		entry := transactionFile{Path: edit.Base.Path, Replacement: &transactionReplacement{
			Stage: stage, SHA256: digestText(edit.After),
		}}
		if edit.Base.Exists {
			entry.Before, err = backupRevision(recovery, "before-"+index, base, edit.Base)
			if err != nil {
				return nil, err
			}
			tx.targets[len(tx.targets)-1].original = entry.Before
		}
		tx.record.Files = append(tx.record.Files, entry)
		edited[edit.Base.Path] = true
	}
	for _, base := range draft.bases {
		if !draft.retainedMasters[base.Path] || edited[base.Path] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		resolved, err := b.resolveDraftBase(base)
		if err != nil {
			return nil, err
		}
		backup, err := backupRevision(recovery, "before-"+strconv.Itoa(len(tx.record.Files)+1), resolved, base)
		if err != nil {
			return nil, err
		}
		tx.record.Files = append(tx.record.Files, transactionFile{Path: base.Path, Before: backup})
	}
	if err := writePrivateFile(recovery, transactionManifest, func(writer io.Writer) error {
		return json.NewEncoder(writer).Encode(tx.record)
	}); err != nil {
		return nil, err
	}
	if err := syncDirectory(recovery); err != nil {
		return nil, err
	}
	if err := state.Rename(preparing, pendingTransaction); err != nil {
		return nil, err
	}
	published = true
	return tx, nil
}

func archiveFileTransaction(state *os.Root, id string) error {
	if err := state.Rename(pendingTransaction, id); err != nil {
		return err
	}
	return syncDirectory(state)
}

func (tx *preparedFileTransaction) close() {
	for _, target := range tx.targets {
		_ = target.directory.Close()
	}
}

func (tx *preparedFileTransaction) removeStages() error {
	var err error
	for _, target := range tx.targets {
		if target.staged {
			err = errors.Join(err, target.directory.Remove(target.stage), syncDirectory(target.directory))
		}
	}
	return err
}

func (b *Instance) installDraftFiles(ctx context.Context, draft *Draft, tx *preparedFileTransaction) (changed bool, err error) {
	for i := range tx.targets {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := tx.targets[i].stageFile(); err != nil {
			return false, err
		}
	}
	if err := b.verifyDraftBases(ctx, draft); err != nil {
		return false, err
	}
	if err := b.verifyDraftSerials(ctx, draft); err != nil {
		return false, err
	}
	// A previously unrelated master can now consume an edited include.
	// Recompute the dependencies before publishing any file.
	if err := verifyDraftDependencies(ctx, b, draft); err != nil {
		return false, err
	}
	if tx.record.Activation != nil {
		if err := b.verifyActivationInputs(ctx, tx.record.Activation); err != nil {
			return false, draftBaseError(err)
		}
	}
	// Once installation starts, finish the disk operation even if the
	// caller disconnects. Disk failures leave the recovery record open.
	for i := range tx.targets {
		replaced, err := b.replaceDraftFile(&tx.targets[i])
		changed = changed || replaced
		if err != nil {
			return changed, err
		}
	}
	return changed, nil
}

func (b *Instance) resolveDraftBase(base FileRevision) (resolvedPath, error) {
	path, err := b.read.resolvePath("", base.Path, true)
	if err != nil {
		return resolvedPath{}, draftBaseError(err)
	}
	if path.absolute() != base.Path || (path.info != nil) != base.Exists ||
		(base.Exists && !path.info.Mode().IsRegular()) {
		return resolvedPath{}, ErrDraftConflict
	}
	return path, nil
}

func backupRevision(dir *os.Root, name string, path resolvedPath, base FileRevision) (*transactionBackup, error) {
	backup := &transactionBackup{Name: name, SHA256: hex.EncodeToString(base.Digest[:])}
	err := writePrivateFile(dir, name, func(writer io.Writer) error {
		var err error
		backup.Metadata, err = snapshotRevision(writer, path, base)
		return err
	})
	return backup, err
}

func snapshotRevision(writer io.Writer, path resolvedPath, base FileRevision) (fileMetadata, error) {
	file, err := path.openRead()
	if err != nil {
		return fileMetadata{}, draftBaseError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fileMetadata{}, err
	}
	if !os.SameFile(path.info, info) {
		return fileMetadata{}, ErrDraftConflict
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(writer, hash), io.LimitReader(file, candidateReadLimit+1))
	if err != nil {
		return fileMetadata{}, err
	}
	if size > candidateReadLimit || [sha256.Size]byte(hash.Sum(nil)) != base.Digest {
		return fileMetadata{}, ErrDraftConflict
	}
	return inspectFileMetadata(file, info)
}

func (t *draftFileTarget) stageFile() error {
	file, err := t.directory.OpenFile(t.stage, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	t.staged = true
	_, err = file.WriteString(t.edit.After)
	if err == nil && t.original == nil {
		// The creating user and a setgid parent supply the new owner/group.
		err = fileMetadata{UID: -1, GID: -1, Mode: 0o640}.install(file)
	} else if err == nil {
		err = t.original.Metadata.install(file)
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func (b *Instance) replaceDraftFile(target *draftFileTarget) (bool, error) {
	base := target.edit.Base
	path, err := b.resolveDraftBase(base)
	if err != nil {
		return false, err
	}
	current, err := b.openZoneWriteDir(path)
	if err != nil {
		return false, draftBaseError(err)
	}
	defer current.Close()
	existingDir, err := target.directory.Stat(".")
	if err != nil {
		return false, err
	}
	currentDir, err := current.Stat(".")
	if err != nil {
		return false, err
	}
	if !os.SameFile(existingDir, currentDir) {
		return false, ErrDraftConflict
	}
	name := filepath.Base(base.Path)
	if base.Exists {
		metadata, err := snapshotRevision(io.Discard, path, base)
		if err != nil {
			return false, err
		}
		original := target.original.Metadata
		if !metadata.matches(original) {
			return false, ErrDraftConflict
		}
		if err := target.directory.Rename(target.stage, name); err != nil {
			return false, err
		}
	} else {
		// The absence check must be atomic with installation to avoid
		// clobbering a file created independently of the app lock.
		dir, err := target.directory.Open(".")
		if err != nil {
			return false, err
		}
		defer dir.Close()
		fd := int(dir.Fd())
		if err := unix.Renameat2(fd, target.stage, fd, name, unix.RENAME_NOREPLACE); err != nil {
			if errors.Is(err, fs.ErrExist) {
				err = errors.Join(ErrDraftConflict, err)
			}
			return false, err
		}
	}
	target.staged = false
	return true, syncDirectory(target.directory)
}

func digestText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
