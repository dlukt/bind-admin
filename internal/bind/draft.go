package bind

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"maps"
	"slices"
)

var (
	ErrDraftChange   = errors.New("invalid draft change")
	ErrDraftConflict = errors.New("draft changes disagree about a file or declaration")
	ErrDraftLimit    = errors.New("draft exceeds the change or file size limits")
)

type DraftDeclaration string

const (
	DraftCreate DraftDeclaration = "create"
	DraftImport DraftDeclaration = "import"
	DraftRemove DraftDeclaration = "remove"
)

// DraftChange adds one declaration change, RRset changes, or both for a zone.
// MasterText contains the initial masterfile for a create. Multiple entries
// for a zone can supply independent RRsets but only one declaration change.
type DraftChange struct {
	Zone        ZoneID           `json:"zone"`
	Declaration DraftDeclaration `json:"declaration"`
	ConfigPath  string           `json:"configPath"`
	MasterFile  string           `json:"masterFile"`
	MasterText  string           `json:"masterText"`
	RRsets      []RRsetChange    `json:"rrsets"`
}

// FileRevision identifies a file's base bytes. Exists distinguishes a new
// file from an empty existing file. Revisions are for server-side comparison.
type FileRevision struct {
	Path   string
	Exists bool
	Digest [sha256.Size]byte
}

// DraftFileEdit carries raw candidate data for validation and application.
// It may contain secrets and must stay on the server.
type DraftFileEdit struct {
	Base  FileRevision
	After string
}

// Draft is a snapshot of a batch. Building it never writes files or runs an
// activation command. Use Preview to obtain the browser-facing projection.
type Draft struct {
	bases   []FileRevision
	files   []DraftFileEdit
	preview DraftPreview

	unit            string
	changes         []DraftChange
	baseConfigPaths []string
	configPaths     []string
	masterPaths     map[string]string
	retainedMasters map[string]bool
}

// BaseRevisions contains both edited files and files used as input when
// resolving declarations and validating records, including masterfile includes.
func (d *Draft) BaseRevisions() []FileRevision { return slices.Clone(d.bases) }

func (d *Draft) CandidateFiles() []DraftFileEdit { return slices.Clone(d.files) }

type DraftPreview struct {
	Files       []DraftDiff
	Views       []DraftView
	Zones       []DraftZone
	Reconfigure bool
	Reload      []ZoneID
	Validation  DraftValidation
}

type DraftView struct {
	Name  string
	Class string
}

type DraftZone struct {
	ID             ZoneID
	Declaration    DraftDeclaration
	ActiveSerial   *uint32
	SerialRelevant bool
}

func (d *Draft) Preview() DraftPreview {
	preview := d.preview
	preview.Files = slices.Clone(preview.Files)
	preview.Views = slices.Clone(preview.Views)
	preview.Zones = slices.Clone(preview.Zones)
	preview.Reload = slices.Clone(preview.Reload)
	for i := range preview.Zones {
		if serial := preview.Zones[i].ActiveSerial; serial != nil {
			value := *serial
			preview.Zones[i].ActiveSerial = &value
		}
	}
	return preview
}

type draftFile struct {
	before       string
	after        string
	replacements []masterReplacement
	config       bool
}

type draftZonePlan struct {
	DraftChange
	masterPaths []string
	ownEdits    map[string]bool
	existing    *Zone
	hasChange   bool
}

type draftBuilder struct {
	instance        *Instance
	inventory       *Inventory
	bases           map[string]FileRevision
	files           map[string]*draftFile
	remaining       int64
	masterPaths     map[string]string
	retainedMasters map[string]bool
}

const draftMaxChanges = 64

// ProposeDraft assembles one set of edits against the current configuration.
// All RRset changes to a zone are planned together against the same snapshot.
func (b *Instance) ProposeDraft(ctx context.Context, changes ...DraftChange) (*Draft, error) {
	plans, err := draftPlans(changes)
	if err != nil {
		return nil, err
	}
	inv, err := b.Inventory(ctx)
	if err != nil {
		return nil, err
	}
	builder := draftBuilder{
		instance: b, inventory: inv, bases: make(map[string]FileRevision),
		files: make(map[string]*draftFile), remaining: masterReadLimit,
		masterPaths: make(map[string]string), retainedMasters: make(map[string]bool),
	}
	for _, path := range inv.Files {
		builder.bases[path] = FileRevision{Path: path, Exists: true, Digest: sha256.Sum256([]byte(inv.files[path].text))}
	}
	for _, plan := range plans {
		if err := builder.planZone(ctx, plan); err != nil {
			return nil, err
		}
	}
	return builder.finish(ctx, plans)
}

func draftPlans(changes []DraftChange) ([]*draftZonePlan, error) {
	if len(changes) == 0 {
		return nil, ErrDraftChange
	}
	if len(changes) > draftMaxChanges {
		return nil, ErrDraftLimit
	}
	var plans []*draftZonePlan
	byZone := make(map[ZoneID]*draftZonePlan)
	for _, change := range changes {
		id, err := NewZoneID(change.Zone.View, change.Zone.Class, change.Zone.Name)
		if err != nil {
			return nil, ErrDraftChange
		}
		switch change.Declaration {
		case DraftCreate, DraftImport:
			if change.MasterFile == "" || (change.Declaration == DraftImport && change.MasterText != "") {
				return nil, ErrDraftChange
			}
		case "", DraftRemove:
			if change.MasterFile != "" || change.MasterText != "" || change.ConfigPath != "" ||
				(change.Declaration == "" && len(change.RRsets) == 0) {
				return nil, ErrDraftChange
			}
		default:
			return nil, ErrDraftChange
		}
		plan := byZone[id]
		if plan == nil {
			plan = &draftZonePlan{DraftChange: DraftChange{Zone: id}}
			byZone[id] = plan
			plans = append(plans, plan)
		}
		for _, rrset := range change.RRsets {
			rrset.RData = slices.Clone(rrset.RData)
			plan.RRsets = append(plan.RRsets, rrset)
		}
		if change.Declaration != "" {
			if plan.Declaration != "" {
				return nil, ErrDraftConflict
			}
			plan.Declaration = change.Declaration
			plan.ConfigPath, plan.MasterFile, plan.MasterText = change.ConfigPath, change.MasterFile, change.MasterText
		}
	}
	for _, plan := range plans {
		if plan.Declaration == DraftRemove && len(plan.RRsets) != 0 {
			return nil, ErrDraftConflict
		}
	}
	return plans, nil
}

func (d *draftBuilder) planZone(ctx context.Context, plan *draftZonePlan) error {
	var declaration ZoneDeclarationProposal
	var err error
	if plan.Declaration == DraftCreate || plan.Declaration == DraftImport {
		declaration, err = d.instance.proposeZoneAddition(ctx, d.inventory,
			ZoneDeclarationTarget{ID: plan.Zone, ConfigPath: plan.ConfigPath}, plan.MasterFile, plan.Declaration == DraftCreate)
	} else {
		var zone Zone
		zone, err = d.inventory.staticPrimary(plan.Zone)
		if err == nil {
			plan.existing = &zone
			if plan.Declaration == DraftRemove {
				declaration, err = d.instance.removePrimary(ctx, d.inventory, zone)
			}
		}
	}
	if err != nil {
		return err
	}
	if plan.Declaration != "" {
		d.addConfigEdit(declaration.File)
		plan.hasChange = true
	}
	if plan.Declaration == DraftRemove {
		return d.rememberRemovedMaster(plan.existing.MasterFile.Name, declaration)
	}
	return d.planMaster(ctx, plan, declaration.MasterFilePath)
}

func (d *draftBuilder) addConfigEdit(edit ConfigFileEdit) {
	file := d.files[edit.Path]
	if file == nil {
		file = &draftFile{before: string(edit.Before), config: true}
		d.files[edit.Path] = file
	}
	end := len(edit.After) - (len(edit.Before) - edit.End)
	file.replacements = append(file.replacements, masterReplacement{
		textSpan: textSpan{edit.Start, edit.End}, text: string(edit.After[edit.Start:end]),
	})
}

func (d *draftBuilder) rememberRemovedMaster(name string, proposal ZoneDeclarationProposal) error {
	path := proposal.MasterFilePath
	if err := d.rememberMasterTarget(name, path); err != nil {
		return err
	}
	if !proposal.MasterFileExists {
		return d.rememberBase(FileRevision{Path: path})
	}
	file, resolved, err := d.instance.OpenRead("", path)
	if err != nil {
		return err
	}
	defer file.Close()
	if resolved != path {
		return ErrDraftConflict
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, d.remaining+1))
	if err != nil {
		return err
	}
	if size > d.remaining {
		return ErrDraftLimit
	}
	d.remaining -= size
	d.retainedMasters[path] = true
	return d.rememberBase(FileRevision{Path: path, Exists: true, Digest: [sha256.Size]byte(hash.Sum(nil))})
}

func (d *draftBuilder) rememberBase(revision FileRevision) error {
	if prior, ok := d.bases[revision.Path]; ok && prior != revision {
		return ErrDraftConflict
	}
	d.bases[revision.Path] = revision
	return nil
}

func (d *draftBuilder) planMaster(ctx context.Context, plan *draftZonePlan, path string) error {
	if plan.existing != nil {
		path = plan.existing.MasterFile.Path
	}
	var newPath string
	if plan.Declaration == DraftCreate {
		if _, ok := d.bases[path]; ok {
			return ErrDraftConflict
		}
		newPath = path
	}
	master, err := d.readMaster(ctx, plan.Zone, path, newPath, plan.MasterText)
	if err != nil {
		return err
	}
	if plan.Declaration == DraftImport && master.path != path {
		return ErrDraftConflict
	}
	plan.masterPaths = master.paths
	if err := d.rememberMasterBases(master, newPath); err != nil {
		return err
	}
	var edits []MasterFileEdit
	if len(plan.RRsets) != 0 {
		edits, err = d.instance.proposeRRsetEdits(ctx, master, newPath, plan.RRsets)
	} else {
		err = master.Validate()
	}
	if err != nil {
		return err
	}
	plan.ownEdits = make(map[string]bool)
	candidate := plan.MasterText
	for _, edit := range edits {
		if edit.Path == newPath {
			candidate = string(edit.After)
			continue
		}
		if err := d.addMasterEdit(plan, edit); err != nil {
			return err
		}
	}
	if newPath != "" {
		plan.ownEdits[newPath] = true
		d.files[newPath] = &draftFile{after: candidate, replacements: []masterReplacement{{text: candidate}}}
	}
	return nil
}

func (d *draftBuilder) rememberMasterBases(master *MasterFile, newPath string) error {
	for name, path := range master.targets {
		if err := d.rememberMasterTarget(name, path); err != nil {
			return err
		}
	}
	for _, name := range master.paths {
		revision := FileRevision{Path: name, Exists: name != newPath}
		if revision.Exists {
			revision.Digest = sha256.Sum256([]byte(master.files[name].text))
		}
		if err := d.rememberBase(revision); err != nil {
			return err
		}
	}
	return nil
}

func (d *draftBuilder) rememberMasterTarget(name, path string) error {
	name = absoluteBINDPath(d.inventory.WorkingDirectory, name)
	if prior := d.masterPaths[name]; prior != "" && prior != path {
		return ErrDraftConflict
	}
	d.masterPaths[name] = path
	return nil
}

func (d *draftBuilder) readMaster(ctx context.Context, id ZoneID, path, newPath, initialText string) (*MasterFile, error) {
	return scanMasterFile(ctx, id, path, func(name string, remaining int64) (string, string, error) {
		resolved, text := newPath, initialText
		if name != newPath {
			var err error
			resolved, text, err = d.instance.loadMasterSource(d.inventory.WorkingDirectory, name, min(remaining, d.remaining))
			if err != nil {
				return "", "", err
			}
		}
		if size := int64(len(text)); size > d.remaining {
			return "", "", ErrDraftLimit
		} else {
			d.remaining -= size
		}
		return resolved, text, nil
	})
}

func (d *draftBuilder) addMasterEdit(plan *draftZonePlan, edit MasterFileEdit) error {
	if d.inventory.files[edit.Path] != nil || !d.bases[edit.Path].Exists {
		return ErrDraftConflict
	}
	before, after := string(edit.Before), string(edit.After)
	if before == after {
		return nil
	}
	if prior := d.files[edit.Path]; prior != nil && prior.after != after {
		return ErrDraftConflict
	}
	d.files[edit.Path] = &draftFile{before: before, after: after, replacements: edit.replacements}
	plan.ownEdits[edit.Path], plan.hasChange = true, true
	return nil
}

func (d *draftBuilder) finish(ctx context.Context, plans []*draftZonePlan) (*Draft, error) {
	for _, plan := range plans {
		// One plan cannot silently change the parsing context of another.
		for _, path := range plan.masterPaths {
			if d.files[path] != nil && !plan.ownEdits[path] {
				return nil, ErrDraftConflict
			}
		}
	}
	inv := d.inventory
	draft := &Draft{
		unit: d.instance.cfg.Unit, baseConfigPaths: configPaths(inv.MainConfig, inv.WorkingDirectory, inv.Includes),
		configPaths: d.candidateConfigPaths(), masterPaths: d.masterPaths, retainedMasters: d.retainedMasters,
	}
	for _, plan := range plans {
		draft.changes = append(draft.changes, plan.DraftChange)
	}
	if err := d.projectZones(ctx, plans, &draft.preview); err != nil {
		return nil, err
	}
	previewBytes := 0
	for _, path := range slices.Sorted(maps.Keys(d.bases)) {
		base := d.bases[path]
		draft.bases = append(draft.bases, base)
		file := d.files[path]
		if file == nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if file.config {
			file.after = spliceMasterText(file.before, file.replacements)
			draft.preview.Reconfigure = true
		}
		draft.files = append(draft.files, DraftFileEdit{Base: base, After: file.after})
		diff := file.diff(path, draftPreviewLimit-previewBytes)
		previewBytes += len(diff.Text)
		draft.preview.Files = append(draft.preview.Files, diff)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return draft, nil
}

func (d *draftBuilder) candidateConfigPaths() []string {
	inv := d.inventory
	paths := make([]string, 0, len(inv.Includes)+2)
	paths = append(paths, inv.MainConfig, inv.WorkingDirectory)
	removed := make([]bool, len(inv.Includes)+1)
	for i, include := range inv.Includes {
		// Removing a declaration can remove an include and its whole
		// subtree. Continue checking the targets of surviving occurrences.
		removed[i+1] = removed[include.Parent]
		if file := d.files[include.Source.File]; file != nil && file.config && !removed[i+1] {
			removed[i+1] = slices.ContainsFunc(file.replacements, func(edit masterReplacement) bool {
				return edit.start <= include.Source.Offset && include.Source.Offset < edit.end
			})
		}
		if !removed[i+1] {
			paths = append(paths, include.Target)
		}
	}
	return paths
}

func (d *draftBuilder) projectZones(ctx context.Context, plans []*draftZonePlan, preview *DraftPreview) error {
	affected := make(map[ZoneID]DraftZone)
	live := make(map[ZoneID]Zone)
	reload := make(map[ZoneID]bool)
	for _, plan := range plans {
		if !plan.hasChange {
			continue
		}
		affected[plan.Zone] = DraftZone{ID: plan.Zone, Declaration: plan.Declaration}
		if plan.existing != nil {
			live[plan.Zone] = *plan.existing
			if plan.Declaration == "" {
				reload[plan.Zone] = true
			}
		}
	}
	otherZones, err := d.masterDependents(ctx, affected)
	if err != nil {
		return err
	}
	for _, zone := range otherZones {
		affected[zone.ID] = DraftZone{ID: zone.ID}
		live[zone.ID], reload[zone.ID] = zone, true
	}
	for _, zone := range d.inventory.Zones {
		if zone.InView != nil && reload[*zone.InView] {
			affected[zone.ID] = DraftZone{ID: zone.ID}
		}
	}
	views := make(map[DraftView]bool)
	ids := slices.SortedFunc(maps.Keys(affected), compareDraftZone)
	statusContext, cancel := context.WithTimeout(ctx, d.instance.runner.timeout)
	defer cancel()
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		zone := affected[id]
		if existing, ok := live[id]; ok {
			zone.SerialRelevant = true
			if statusContext.Err() == nil {
				if status, err := d.instance.ZoneStatus(statusContext, existing); err == nil {
					zone.ActiveSerial = &status.Serial
				}
			}
		}
		preview.Zones = append(preview.Zones, zone)
		if reload[id] {
			preview.Reload = append(preview.Reload, id)
		}
		view := DraftView{Name: id.View, Class: id.Class}
		if !views[view] {
			views[view] = true
			preview.Views = append(preview.Views, view)
		}
	}
	return nil
}

// masterDependents finds other configured static primaries using an edited
// masterfile, directly or through an include. Their loaded data needs a reload
// even if no RRset change addressed those zones directly.
func (d *draftBuilder) masterDependents(ctx context.Context, affected map[ZoneID]DraftZone) ([]Zone, error) {
	edited := make(map[string]bool)
	for path, candidate := range d.files {
		if !candidate.config && d.bases[path].Exists {
			edited[path] = true
		}
	}
	if len(edited) == 0 {
		return nil, nil
	}
	var dependents []Zone
	for _, zone := range d.inventory.Zones {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if zone.MasterFile == nil {
			continue
		}
		static := isStaticPrimary(zone)
		if _, present := affected[zone.ID]; present && static {
			continue
		}
		path, err := d.instance.read.resolve("", zone.MasterFile.Path)
		if err != nil {
			continue
		}
		if !static {
			if edited[path.absolute()] {
				return nil, ErrDraftConflict
			}
			continue
		}
		if edited[path.absolute()] {
			dependents = append(dependents, zone)
			continue
		}
		master, err := d.readMaster(ctx, zone.ID, path.absolute(), "", "")
		if errors.Is(err, ErrDraftLimit) || errors.Is(err, ErrMasterLimit) {
			return nil, err
		}
		if err != nil {
			continue
		}
		if slices.ContainsFunc(master.paths, func(path string) bool { return edited[path] }) {
			if err := d.rememberMasterBases(master, ""); err != nil {
				return nil, err
			}
			dependents = append(dependents, zone)
		}
	}
	return dependents, nil
}

func compareDraftZone(a, b ZoneID) int {
	if order := cmp.Compare(a.View, b.View); order != 0 {
		return order
	}
	if order := cmp.Compare(a.Class, b.Class); order != 0 {
		return order
	}
	return cmp.Compare(a.Name, b.Name)
}
