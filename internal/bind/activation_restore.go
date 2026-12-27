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
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

const restorationManifest = "restoration.json"

type draftRestoration struct {
	Images  map[string]transactionBackup
	Serials []restorationSerial
}

type restorationSerial struct {
	Zone   ZoneID
	Serial uint32
}

func (r *draftRestoration) serial(id ZoneID) *uint32 {
	for _, entry := range r.Serials {
		if entry.Zone == id {
			return new(entry.Serial)
		}
	}
	return nil
}

func (b *Instance) verifyActivationInputs(ctx context.Context, plan *draftActivationPlan) error {
	draft := &Draft{bases: plan.Guards, masterPaths: plan.MasterPaths}
	return newCandidateInputs(b, draft).verifyBases(ctx, draft)
}

func (b *Instance) verifyActivationFiles(ctx context.Context, record *FileTransaction, restoration *draftRestoration) error {
	plan := record.Activation
	if err := b.verifyActivationInputs(ctx, plan); err != nil {
		return &DraftActivationError{Operation: "check-files", Err: err}
	}
	for _, file := range record.Files {
		if file.Replacement == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := b.recoveryFileRevision(file.Path)
		if err != nil {
			return &DraftActivationError{Operation: "check-file", Path: file.Path, Err: err}
		}
		wanted := file.Replacement.SHA256
		if restoration != nil {
			switch image := restoration.image(file); {
			case image != nil:
				wanted = image.SHA256
			default:
				wanted = ""
			}
		}
		if current.Exists != (wanted != "") || current.Exists && hex.EncodeToString(current.Digest[:]) != wanted {
			return &DraftActivationError{Operation: "check-file", Path: file.Path, Err: ErrDraftConflict}
		}
	}
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return &DraftActivationError{Operation: "check-config", Err: err}
	}
	expected := plan.CandidateConfigPaths
	if restoration != nil {
		expected = plan.OriginalConfigPaths
	}
	if !slices.Equal(expected, configPaths(scan.main, scan.directory, scan.includes)) {
		return &DraftActivationError{Operation: "check-config", Err: ErrDraftConflict}
	}
	return nil
}

func readDraftRestoration(pending *os.Root) (*draftRestoration, error) {
	data, err := pending.ReadFile(restorationManifest)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	restore := new(draftRestoration)
	if err := json.Unmarshal(data, restore); err != nil {
		return nil, err
	}
	return restore, nil
}

func prepareDraftRestoration(pending *os.Root, record *FileTransaction, live map[ZoneID]DraftZoneObservation, started bool) (*draftRestoration, error) {
	restoration, edits, err := planRestorationSerials(record.Activation, live, started)
	if err != nil {
		return nil, err
	}
	byPath := make(map[string]transactionFile, len(record.Files))
	for _, file := range record.Files {
		byPath[file.Path] = file
	}
	for _, path := range slices.Sorted(maps.Keys(edits)) {
		file := byPath[path]
		if file.Before == nil || file.Replacement == nil {
			// A recovery-only SOA edit could affect a zone outside
			// the checked dependency set.
			return nil, &DraftActivationError{Operation: "restoration-serial", Path: path, Err: ErrDraftSerialUnavailable}
		}
		original, err := readRestorationImage(pending, file.Before)
		if err != nil {
			return nil, err
		}
		patches := edits[path]
		slices.SortFunc(patches, func(a, b masterReplacement) int { return a.start - b.start })
		for i, patch := range patches {
			if patch.start < 0 || patch.end <= patch.start || patch.end > len(original) || i > 0 && patches[i-1].end > patch.start {
				return nil, ErrDraftConflict
			}
		}
		text := spliceMasterText(original, patches)
		image := *file.Before
		image.Name, image.SHA256 = "restore-"+rand.Text(), digestText(text)
		if err := writePrivateFile(pending, image.Name, func(w io.Writer) error {
			_, err := io.WriteString(w, text)
			return err
		}); err != nil {
			return nil, err
		}
		restoration.Images[path] = image
	}
	temp := ".restoration-" + rand.Text()
	if err := writePrivateFile(pending, temp, func(w io.Writer) error {
		return json.NewEncoder(w).Encode(restoration)
	}); err != nil {
		return nil, err
	}
	if err := pending.Rename(temp, restorationManifest); err != nil {
		return nil, err
	}
	if err := syncDirectory(pending); err != nil {
		return nil, err
	}
	return restoration, nil
}

func planRestorationSerials(plan *draftActivationPlan, live map[ZoneID]DraftZoneObservation, started bool) (*draftRestoration, map[string][]masterReplacement, error) {
	type location struct {
		path   string
		offset int
	}
	type serialGroup struct {
		source *activationSOASource
		zones  []ZoneID
		bases  []uint32
		bump   bool
	}
	var groups []serialGroup
	bySource := make(map[location]int)
	for _, zone := range plan.Zones {
		before := activationSerial(zone.Before)
		if before == nil {
			continue
		}
		bases := []uint32{*before}
		for _, seen := range []*uint32{
			zone.Initial.LoadedSerial, zone.Initial.SignedSerial,
			live[zone.ID].LoadedSerial, live[zone.ID].SignedSerial,
		} {
			if seen != nil {
				bases = append(bases, *seen)
			}
		}
		if candidate := activationSerial(zone.After); started && candidate != nil {
			// A successful control reply is unnecessary for publication.
			bases = append(bases, *candidate)
		}
		bump := slices.ContainsFunc(bases[1:], func(value uint32) bool {
			return value != *before && !serialAfter(*before, value)
		})
		field := zone.BeforeSOA
		if field == nil || len(field.Spans) == 0 {
			if bump {
				return nil, nil, &DraftActivationError{Operation: "restoration-serial", Zone: zone.ID, Err: ErrSourceModeRequired}
			}
			continue
		}
		at := location{field.Path, field.Spans[0].Start}
		index, ok := bySource[at]
		if !ok {
			index = len(groups)
			bySource[at] = index
			groups = append(groups, serialGroup{source: field})
		}
		group := &groups[index]
		group.zones = append(group.zones, zone.ID)
		group.bases = append(group.bases, bases...)
		group.bump = group.bump || bump
	}
	restoration := &draftRestoration{Images: make(map[string]transactionBackup)}
	edits := make(map[string][]masterReplacement)
	for _, group := range groups {
		if !group.bump {
			continue
		}
		serial, err := nextSOASerial(group.bases)
		if err != nil {
			return nil, nil, &DraftActivationError{Operation: "restoration-serial", Zone: group.zones[0], Err: err}
		}
		for _, id := range group.zones {
			restoration.Serials = append(restoration.Serials, restorationSerial{Zone: id, Serial: serial})
		}
		field := group.source
		digits := strconv.FormatUint(uint64(serial), 10)
		if field.Hex {
			digits = fmt.Sprintf("%08x", serial)
		}
		for _, span := range field.Spans {
			value := digits
			if field.Hex {
				count := span.End - span.Start
				if count <= 0 || count > len(digits) {
					return nil, nil, ErrDraftConflict
				}
				value, digits = digits[:count], digits[count:]
			}
			edits[field.Path] = append(edits[field.Path], masterReplacement{textSpan: textSpan{span.Start, span.End}, text: value})
		}
	}
	return restoration, edits, nil
}

func readRestorationImage(pending *os.Root, image *transactionBackup) (string, error) {
	file, err := pending.OpenFile(image.Name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errPathType
	}
	data, err := io.ReadAll(io.LimitReader(file, candidateReadLimit+1))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	if len(data) > candidateReadLimit || hex.EncodeToString(sum[:]) != image.SHA256 {
		return "", ErrDraftConflict
	}
	return string(data), nil
}

func (b *Instance) restoreDraftFiles(ctx context.Context, pending *os.Root, record *FileTransaction, restoration *draftRestoration, result *DraftActivation) error {
	type restoreFile struct {
		record  transactionFile
		current FileRevision
		image   *transactionBackup
	}
	var files []restoreFile
	for _, entry := range record.Files {
		if entry.Replacement == nil {
			continue
		}
		current, err := b.recoveryFileRevision(entry.Path)
		if err != nil {
			return &DraftActivationError{Operation: "check-file", Path: entry.Path, Err: err}
		}
		image := restoration.image(entry)
		if !restorableRevision(current, entry, image) {
			result.FileState = "conflict"
			return &DraftActivationError{Operation: "check-file", Path: entry.Path, Err: ErrDraftConflict}
		}
		files = append(files, restoreFile{entry, current, image})
	}
	// Undo in reverse order so configuration is restored before a newly
	// created masterfile it references is removed.
	for i := len(files) - 1; i >= 0; i-- {
		if err := ctx.Err(); err != nil {
			return err
		}
		file := files[i]
		result.FileState = "partial"
		if err := b.restoreDraftFile(pending, file.record, file.current, file.image); err != nil {
			return &DraftActivationError{Operation: "restore-file", Path: file.record.Path, Err: err}
		}
	}
	result.FileState = "restored"
	return nil
}

func (r *draftRestoration) image(file transactionFile) *transactionBackup {
	if image, ok := r.Images[file.Path]; ok {
		return &image
	}
	return file.Before
}

func (b *Instance) recoveryFileRevision(name string) (FileRevision, error) {
	path, err := b.read.resolvePath("", name, true)
	if err != nil {
		return FileRevision{}, err
	}
	if path.absolute() != name {
		return FileRevision{}, ErrDraftConflict
	}
	revision := FileRevision{Path: name, Exists: path.info != nil}
	if !revision.Exists {
		return revision, nil
	}
	file, err := path.openRead()
	if err != nil {
		return FileRevision{}, err
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, candidateReadLimit+1))
	if err != nil {
		return FileRevision{}, err
	}
	if n > candidateReadLimit {
		return FileRevision{}, ErrDraftLimit
	}
	revision.Digest = [sha256.Size]byte(hash.Sum(nil))
	return revision, nil
}

func restorableRevision(revision FileRevision, entry transactionFile, target *transactionBackup) bool {
	if !revision.Exists {
		return entry.Before == nil
	}
	digest := hex.EncodeToString(revision.Digest[:])
	return digest == entry.Replacement.SHA256 ||
		entry.Before != nil && digest == entry.Before.SHA256 ||
		target != nil && digest == target.SHA256
}

func (b *Instance) restoreDraftFile(pending *os.Root, entry transactionFile, current FileRevision, image *transactionBackup) error {
	path, err := b.resolveDraftBase(current)
	if err != nil {
		return err
	}
	dir, err := b.openZoneWriteDir(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	stage := entry.Replacement.Stage + "-restore"
	for _, name := range []string{entry.Replacement.Stage, stage} {
		if err := removeRestorationStage(dir, name); err != nil {
			return err
		}
	}
	if image == nil {
		if !current.Exists {
			return nil
		}
		if _, err := snapshotRevision(io.Discard, path, current); err != nil {
			return err
		}
		if err := dir.Remove(filepath.Base(entry.Path)); err != nil {
			return err
		}
		return syncDirectory(dir)
	}
	if hex.EncodeToString(current.Digest[:]) == image.SHA256 {
		metadata, err := snapshotRevision(io.Discard, path, current)
		if err != nil {
			return err
		}
		if !metadata.matches(image.Metadata) {
			return ErrDraftConflict
		}
		return syncDirectory(dir)
	}
	text, err := readRestorationImage(pending, image)
	if err != nil {
		return err
	}
	target := draftFileTarget{
		edit: DraftFileEdit{Base: current, After: text}, directory: dir,
		stage: stage, original: image,
	}
	if err := target.stageFile(); err != nil {
		return errors.Join(err, removeRestorationStage(dir, stage))
	}
	_, err = b.replaceDraftFile(&target)
	if target.staged {
		err = errors.Join(err, removeRestorationStage(dir, stage))
	}
	return err
}

func removeRestorationStage(dir *os.Root, name string) error {
	info, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return ErrDraftConflict
	}
	if err := dir.Remove(name); err != nil {
		return err
	}
	return syncDirectory(dir)
}
