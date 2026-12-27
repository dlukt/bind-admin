package bind

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	ErrConfigSourceTarget = errors.New("configuration file is not an approved source editor target")
	ErrConfigSourceText   = errors.New("configuration source is not valid UTF-8 text")
	ErrConfigSourceMasked = errors.New("protected configuration text was changed")
)

// Leave space for the percent-encoded HTML form and its other fields.
const configSourceLimit = 256 << 10

// ConfigSource is the file displayed in the editor and its server-side base.
// The caller should issue a session-bound revision token, never send Digest.
type ConfigSource struct {
	Path   string
	Text   string
	Digest [sha256.Size]byte

	scan       *configScan
	projection configSourceProjection
	secrets    map[string][]configSourceMask
}

// CheckConfigSource verifies that the inventory file can be replaced using
// both pinned roots. It does not expose any of the file's contents.
func (b *Instance) CheckConfigSource(inv *Inventory, name string) error {
	return b.checkConfigSource(inv.files[name])
}

func (b *Instance) checkConfigSource(file *configFile) error {
	if file == nil {
		return ErrConfigSourceTarget
	}
	if len(file.text) > configSourceLimit {
		return ErrDraftLimit
	}
	path, err := b.read.resolve("", file.path)
	if err != nil {
		return err
	}
	if path.absolute() != file.path || !path.info.Mode().IsRegular() {
		return ErrConfigSourceTarget
	}
	return b.checkZoneWriteGrant(path)
}

// ReadConfigSource projects a physical file from the expanded include graph.
// Walk the graph even for a fragment so secret operands supplied by that
// file are still recognized.
func (b *Instance) ReadConfigSource(ctx context.Context, name string) (*ConfigSource, error) {
	scan, err := b.scanConfig(ctx)
	if err != nil {
		return nil, err
	}
	return b.readConfigSource(scan, name, scan.configSourceSecrets())
}

func (b *Instance) readConfigSource(scan *configScan, name string, secrets map[string][]configSourceMask) (*ConfigSource, error) {
	file := scan.files[name]
	if err := b.checkConfigSource(file); err != nil {
		return nil, err
	}
	projection := projectConfigSource(file.text, secrets[name])
	text := normalizeSourceNewlines(projection.text)
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return nil, ErrConfigSourceText
	}
	if len(text) > configSourceLimit {
		return nil, ErrDraftLimit
	}
	// A change in another file can give the same physical fragment a
	// different meaning. Bind the editor to the entire expanded snapshot.
	hash := sha256.New()
	for _, path := range configPaths(scan.main, scan.directory, scan.includes) {
		io.WriteString(hash, path+"\x00")
	}
	for _, path := range scan.paths {
		digest := sha256.Sum256([]byte(scan.files[path].text))
		hash.Write(digest[:])
	}
	return &ConfigSource{Path: name, Text: text, Digest: [sha256.Size]byte(hash.Sum(nil)), scan: scan, projection: projection, secrets: secrets}, nil
}

// ProposeConfigDraft reconstructs protected text, validates the candidate
// include graph against the allowed paths, and builds the normal draft.
func (b *Instance) ProposeConfigDraft(ctx context.Context, source *ConfigSource, text string) (*Draft, error) {
	if source == nil || source.scan == nil || source.scan.instance != b {
		return nil, ErrDraftChange
	}
	if len(text) > configSourceLimit {
		return nil, ErrDraftLimit
	}
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return nil, ErrConfigSourceText
	}
	restored, markers, err := source.projection.restore(text)
	if err != nil {
		return nil, err
	}
	return b.proposeConfigDraft(ctx, source, restored, markers, nil)
}

// Both the text editor and exact edits to a parsed setting use the same
// candidate graph, protection checks, diff and activation plan.
func (b *Instance) proposeConfigDraft(ctx context.Context, source *ConfigSource, restored string, markers []configSourceMask, attached *configIncludeReference) (*Draft, error) {
	scan := source.scan
	file := scan.files[source.Path]
	if err := b.checkConfigSource(file); err != nil {
		return nil, err
	}
	draft := &Draft{
		unit:            b.cfg.Unit,
		baseConfigPaths: configPaths(scan.main, scan.directory, scan.includes),
		preview:         DraftPreview{ConfigPath: file.path},
	}
	if restored == file.text {
		return draft, nil
	}
	if len(restored) > configSourceLimit {
		return nil, ErrDraftLimit
	}
	for _, path := range scan.paths {
		draft.bases = append(draft.bases, configSourceRevision(scan.files[path]))
	}
	draft.files = []DraftFileEdit{{Base: configSourceRevision(file), After: restored}}

	inputs := newCandidateInputs(b, draft)
	candidate, err := b.scanConfigFrom(ctx, inputs.open)
	if err != nil {
		return nil, err
	}
	draft.configPaths = configPaths(candidate.main, candidate.directory, candidate.includes)
	for _, path := range candidate.paths {
		if scan.files[path] == nil {
			draft.bases = append(draft.bases, configSourceRevision(candidate.files[path]))
		}
	}
	secrets := candidate.configSourceSecrets()
	after := projectConfigSource(restored, secrets[file.path])
	if !keepsConfigSourceMasks(markers, after.masks) {
		return nil, ErrConfigSourceMasked
	}
	// Editing an include or enclosing block must not expose a credential
	// supplied by a different, otherwise unchanged physical file.
	beforeOccurrences, afterOccurrences := configSourceOccurrences(scan), configSourceOccurrences(candidate)
	for path, previous := range source.secrets {
		if path == file.path || candidate.files[path] == nil {
			continue
		}
		if !slices.Equal(previous, secrets[path]) || beforeOccurrences[path] != afterOccurrences[path] {
			return nil, ErrConfigSourceMasked
		}
	}

	if err := b.guardConfigServiceFiles(ctx, draft, inputs, scan, candidate, attached); err != nil {
		return nil, err
	}
	draft.preview.Reconfigure = true
	draft.preview.Files = []DraftDiff{configSourceDiff(file.path, source.projection.redacted(), after.redacted())}
	err = projectConfigDraft(ctx, &draft.preview, scan, candidate)
	if err != nil {
		return nil, err
	}
	return draft, nil
}

func configSourceOccurrences(scan *configScan) map[string]int {
	counts := make(map[string]int)
	for _, include := range scan.includes {
		counts[include.Target]++
	}
	return counts
}

func configSourceRevision(file *configFile) FileRevision {
	return FileRevision{Path: file.path, Exists: true, Digest: sha256.Sum256([]byte(file.text))}
}

func projectConfigDraft(ctx context.Context, preview *DraftPreview, before, after *configScan) error {
	prior, err := before.inventory(ctx)
	if err != nil {
		return err
	}
	next, err := after.inventory(ctx)
	if err != nil {
		return err
	}
	seen := make(map[DraftView]bool)
	for _, inv := range []*Inventory{prior, next} {
		for _, view := range inv.Views {
			entry := DraftView{Name: view.Name, Class: view.Class}
			if !seen[entry] {
				seen[entry] = true
				preview.Views = append(preview.Views, entry)
			}
		}
	}
	preview.ResponsePolicyZones = changedResponsePolicyZones(prior, next)
	return nil
}
