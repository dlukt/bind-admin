package bind

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/dlukt/namedzone"
)

const candidateReadLimit = configReadLimit + masterReadLimit

// The checker inherits one directory descriptor. Using it in the candidate
// avoids passing the state directory's spelling through BIND's include glob.
const candidateDirectory = "/proc/self/fd/3"

type candidateInputs struct {
	instance  *Instance
	bases     map[string]FileRevision
	edits     map[string]string
	readFiles map[string]string
	remaining int64
}

func newCandidateInputs(b *Instance, draft *Draft) *candidateInputs {
	inputs := &candidateInputs{
		instance: b, remaining: candidateReadLimit,
		bases: make(map[string]FileRevision), edits: make(map[string]string),
		readFiles: make(map[string]string),
	}
	if draft != nil {
		for _, base := range draft.bases {
			inputs.bases[base.Path] = base
		}
		for _, edit := range draft.files {
			inputs.edits[edit.Base.Path] = edit.After
		}
	}
	return inputs
}

// Read the original through a pinned root before substituting candidate bytes.
// An absent file can be staged only if it was absent in the draft's base.
func (c *candidateInputs) read(directory, name string) (string, string, error) {
	path, err := c.instance.read.resolvePath(directory, name, true)
	if err != nil {
		return "", "", err
	}
	resolved := path.absolute()
	if text, read := c.readFiles[resolved]; read {
		return resolved, text, nil
	}
	base, hasBase := c.bases[resolved]
	exists := path.info != nil
	if hasBase && base.Exists != exists {
		return "", "", ErrDraftConflict
	}
	var text string
	if exists {
		file, err := path.openRead()
		if err != nil {
			return "", "", err
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, c.remaining+1))
		if err != nil {
			return "", "", err
		}
		if int64(len(data)) > c.remaining {
			return "", "", ErrDraftLimit
		}
		if hasBase && sha256.Sum256(data) != base.Digest {
			return "", "", ErrDraftConflict
		}
		text = string(data)
	}
	if edit, edited := c.edits[resolved]; edited {
		text = edit
	} else if !exists {
		return "", "", fs.ErrNotExist
	}
	if int64(len(text)) > c.remaining {
		return "", "", ErrDraftLimit
	}
	c.remaining -= int64(len(text))
	c.readFiles[resolved] = text
	return resolved, text, nil
}

func (c *candidateInputs) open(directory, name string) (io.ReadCloser, string, error) {
	path, text, err := c.read(directory, name)
	if err != nil {
		return nil, "", err
	}
	if strings.IndexByte(text, 0) >= 0 {
		return nil, "", errConfigSyntax
	}
	return io.NopCloser(strings.NewReader(text)), path, nil
}

func (c *candidateInputs) verifyBases(ctx context.Context, draft *Draft) error {
	for name, expected := range draft.masterPaths {
		if err := ctx.Err(); err != nil {
			return err
		}
		path, err := c.instance.read.resolvePath("", name, true)
		if err != nil {
			return err
		}
		if path.absolute() != expected {
			return ErrDraftConflict
		}
	}
	// Removed zones may no longer be loaded. Their original bases still
	// belong to the draft, while every proposed edit must reach a checker.
	for _, base := range draft.bases {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, read := c.readFiles[base.Path]; read {
			continue
		}
		if _, edited := c.edits[base.Path]; edited {
			return ErrDraftConflict
		}
		if !base.Exists {
			path, err := c.instance.read.resolvePath("", base.Path, true)
			if err != nil {
				return err
			}
			if path.absolute() != base.Path || path.info != nil {
				return ErrDraftConflict
			}
			continue
		}
		if path, _, err := c.read("", base.Path); err != nil {
			return err
		} else if path != base.Path {
			return ErrDraftConflict
		}
	}
	return nil
}

type candidateWorkspace struct {
	root   *os.Root
	handle *os.File
	dir    string
	inputs *candidateInputs
	files  map[string]*candidateFile
	config []*candidateFile
	master map[candidateMasterKey]*candidateFile
}

type candidateFile struct {
	source string
	name   string
	text   string
	edits  []masterReplacement
	lines  int
}

func openCandidateWorkspace(stateDir string, inputs *candidateInputs) (*candidateWorkspace, error) {
	if err := checkStateDir(stateDir); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(stateDir, "candidate-")
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(err, os.Remove(dir))
	}
	handle, err := root.Open(".")
	if err != nil {
		return nil, errors.Join(err, root.Close(), os.Remove(dir))
	}
	return &candidateWorkspace{
		root: root, handle: handle, dir: dir, inputs: inputs,
		files: make(map[string]*candidateFile), master: make(map[candidateMasterKey]*candidateFile),
	}, nil
}

func (c *candidateWorkspace) close() error {
	return errors.Join(c.handle.Close(), c.root.Close(), os.RemoveAll(c.dir))
}

func (c *candidateWorkspace) newFile(source, text string) *candidateFile {
	file := &candidateFile{
		source: source, name: "file-" + strconv.Itoa(len(c.files)+1),
		text: text, lines: strings.Count(text, "\n") + 1,
	}
	c.files[file.path()] = file
	return file
}

func (f *candidateFile) path() string {
	return filepath.Join(candidateDirectory, f.name)
}

func (c *candidateWorkspace) write(file *candidateFile) error {
	text := file.text
	if len(file.edits) != 0 {
		text = spliceMasterText(text, file.edits)
	}
	return c.root.WriteFile(file.name, []byte(text), 0o600)
}

func configPaths(main, directory string, includes []Include) []string {
	paths := make([]string, 0, len(includes)+2)
	paths = append(paths, main, directory)
	for _, include := range includes {
		paths = append(paths, include.Target)
	}
	return paths
}

func (c *candidateWorkspace) stageConfig(ctx context.Context, scan *configScan) error {
	if len(scan.includes) > candidateMaxFiles {
		return ErrDraftLimit
	}
	// A source can be included more than once, on opposite sides of a
	// directory change. Keep one candidate per occurrence in parse order.
	main := scan.files[scan.main]
	c.config = append(c.config, c.newFile(main.path, main.text))
	for _, include := range scan.includes {
		if strings.ContainsAny(include.Name, "*?[\\") {
			return &ConfigError{Source: include.Source, Directive: "include", Err: errCandidateIncludePattern}
		}
		target := scan.files[include.Target]
		c.config = append(c.config, c.newFile(target.path, target.text))
	}
	for index, include := range scan.includes {
		if err := c.replaceConfigPath(include.argument, c.config[index+1].path()); err != nil {
			return err
		}
	}
	return c.writeConfig(ctx)
}

func (c *candidateWorkspace) replaceConfigPath(at configPosition, path string) error {
	token, _, err := nextConfigToken(at.file.text[at.offset:])
	if err != nil || token.kind != '"' || token.offset != 0 {
		return at.problem(errConfigSyntax)
	}
	replace := masterReplacement{
		textSpan: textSpan{at.offset, at.offset + len(token.raw)},
		text:     quote + path + quote,
	}
	file := c.config[at.include]
	if !slices.Contains(file.edits, replace) {
		file.edits = append(file.edits, replace)
	}
	return nil
}

func (c *candidateWorkspace) writeConfig(ctx context.Context) error {
	for _, file := range c.config {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.write(file); err != nil {
			return err
		}
	}
	return nil
}

type candidateMasterKey struct {
	name string
	raw  bool
}

type candidateZone struct {
	zone   Zone
	master *candidateFile
	raw    bool
}

const candidateMaxFiles = 4096

// named-checkconf -z loads file-backed primaries, hints and primary redirects.
func loadsMaster(zone Zone) bool {
	if zone.MasterFile == nil || len(zone.EffectiveOptions["dlz"]) != 0 {
		return false
	}
	if values := zone.EffectiveOptions["database"]; len(values) != 0 {
		name, _ := values[0].statement.word()
		if name != "qpzone" && name != "rbt" {
			return false
		}
	}
	switch zone.Type {
	case namedzone.ZonePrimary, namedzone.ZoneHint:
		return true
	case namedzone.ZoneRedirect:
		return len(zone.EffectiveOptions["primaries"]) == 0
	default:
		return false
	}
}

func (c *candidateWorkspace) stageMasters(ctx context.Context, inv *Inventory) ([]candidateZone, error) {
	var zones []candidateZone
	for _, zone := range inv.Zones {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !loadsMaster(zone) {
			continue
		}
		candidate, err := c.stageZone(ctx, inv.WorkingDirectory, zone)
		if err != nil {
			return nil, err
		}
		if err := c.replaceConfigPath(zone.MasterFile.argument, candidate.master.path()); err != nil {
			return nil, err
		}
		zones = append(zones, candidate)
	}
	return zones, c.writeConfig(ctx)
}

func (c *candidateWorkspace) stageZone(ctx context.Context, directory string, zone Zone) (candidateZone, error) {
	var raw bool
	if format := zone.EffectiveOptions["masterfile-format"]; len(format) > 0 && zone.Type != namedzone.ZoneHint {
		word, _ := format[0].statement.word()
		raw = strings.EqualFold(word, "raw")
	}
	path := zone.MasterFile
	master, err := c.stageMaster(ctx, directory, path.Name, raw, path.Source, nil)
	return candidateZone{zone: zone, master: master, raw: raw}, err
}

// Follow only the directives that open more files. BIND can then report
// record and zone validation errors in the unchanged record text.
func (c *candidateWorkspace) stageMaster(ctx context.Context, directory, name string, raw bool, at Source, stack []string) (*candidateFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(stack) == includeDepth {
		return nil, &MasterFileError{Source: at, Err: ErrMasterLimit}
	}
	path, text, err := c.inputs.read(directory, name)
	if err != nil {
		return nil, &MasterFileError{Source: at, Err: err}
	}
	if slices.Contains(stack, path) {
		return nil, &MasterFileError{Source: at, Err: ErrMasterCycle}
	}
	key := candidateMasterKey{name: name, raw: raw}
	if file := c.master[key]; file != nil {
		return file, nil
	}
	if len(c.files) >= candidateMaxFiles {
		return nil, ErrDraftLimit
	}
	file := c.newFile(path, text)
	if !raw {
		if err := c.stageMasterIncludes(ctx, directory, file, append(stack, path)); err != nil {
			return nil, err
		}
	}
	if err := c.write(file); err != nil {
		return nil, err
	}
	c.master[key] = file
	return file, nil
}

func (c *candidateWorkspace) stageMasterIncludes(ctx context.Context, directory string, file *candidateFile, stack []string) error {
	if offset := strings.IndexByte(file.text, 0); offset >= 0 {
		return &MasterFileError{
			Source: Source{File: file.source, Line: strings.Count(file.text[:offset], "\n") + 1, Column: 1},
			Err:    ErrMasterSyntax,
		}
	}
	lexer := masterLexer{text: file.text, pathScan: true}
	line := 1
	for lexer.pos < len(file.text) {
		if err := ctx.Err(); err != nil {
			return err
		}
		start := lexer.pos
		stmt, err := lexer.next()
		at := Source{File: file.source, Line: line + strings.Count(file.text[start:stmt.lineStart], "\n"), Column: 1}
		if err != nil {
			return &MasterFileError{Source: at, Err: ErrMasterSyntax}
		}
		line += strings.Count(file.text[start:lexer.pos], "\n")
		if len(stmt.tokens) == 0 {
			continue
		}
		directive := stmt.tokens[0]
		if !strings.EqualFold(masterUnquote(file.text[directive.start:directive.end]), "$INCLUDE") {
			continue
		}
		if len(stmt.tokens) < 2 {
			return &MasterFileError{Source: at, Err: ErrMasterSyntax}
		}
		operand := stmt.tokens[1]
		name := masterUnquote(file.text[operand.start:operand.end])
		child, err := c.stageMaster(ctx, directory, name, false, at, stack)
		if err != nil {
			return err
		}
		file.edits = append(file.edits, masterReplacement{textSpan: operand, text: quote + child.path() + quote})
	}
	return nil
}
