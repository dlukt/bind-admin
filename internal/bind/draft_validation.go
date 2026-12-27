package bind

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// DraftValidation is the displayable result of checking a candidate. It
// contains source positions and recognized diagnostics, never process output.
type DraftValidation struct {
	Checks []DraftCheck
}

type DraftCheck struct {
	Command     string
	Zone        ZoneID
	Passed      bool
	Diagnostics []DraftDiagnostic
}

type DraftDiagnostic struct {
	Source  Source
	Message string
}

var errCandidateIncludePattern = errors.New("configuration include patterns cannot be staged")

// Passed requires both primary checks and every additional check that ran.
// A file draft checks configuration syntax and loading. A dynamic draft
// checks the live transfer and the proposed DNS UPDATE.
func (v DraftValidation) Passed() bool {
	return len(v.Checks) >= 2 && !slices.ContainsFunc(v.Checks, func(check DraftCheck) bool { return !check.Passed })
}

// ValidateDraft checks a draft without publishing it. File checks use
// private copies at the resolved include and masterfile operands. Dynamic
// checks use the live records and the prepared DNS UPDATE request.
func (b *Instance) ValidateDraft(ctx context.Context, draft *Draft) (DraftValidation, error) {
	if draft == nil {
		return DraftValidation{}, ErrDraftChange
	}
	if draft.dnsUpdate != nil {
		_, validation, err := b.prepareDynamicUpdate(ctx, draft)
		return validation, err
	}
	if len(draft.files) == 0 {
		return DraftValidation{}, nil
	}
	if err := b.verifyConfigServiceFiles(ctx, draft); err != nil {
		return DraftValidation{}, err
	}
	return b.validateConfiguration(ctx, draft)
}

func (b *Instance) validateConfiguration(ctx context.Context, draft *Draft) (result DraftValidation, err error) {
	inputs := newCandidateInputs(b, draft)
	scan, err := b.scanConfigFrom(ctx, inputs.open)
	if err != nil {
		return result, err
	}
	if draft != nil && !slices.Equal(draft.configPaths, configPaths(scan.main, scan.directory, scan.includes)) {
		return result, ErrDraftConflict
	}
	workspace, err := openCandidateWorkspace(b.cfg.StateDir, inputs)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, workspace.close()) }()

	if err := workspace.stageConfig(ctx, scan); err != nil {
		return result, err
	}
	main := workspace.config[0]
	confSource := Source{File: main.source, Line: 1}
	// The checker's -c flag suppresses loading shared libraries from
	// plugin declarations while still checking BIND configuration syntax.
	conf, _, err := workspace.check(ctx, b.runner, DraftCheck{Command: "named-checkconf"}, confSource,
		b.cfg.WorkDir, b.cfg.Tools.CheckConf, "-c", main.path())
	result.Checks = append(result.Checks, conf)
	if err != nil || !conf.Passed {
		return result, err
	}
	inv, err := scan.inventory(ctx)
	if err != nil {
		return result, err
	}
	zones, err := workspace.stageMasters(ctx, inv)
	if err != nil {
		return result, err
	}
	if draft != nil {
		if err := inputs.verifyBases(ctx, draft); err != nil {
			return result, err
		}
	}
	load, _, err := workspace.check(ctx, b.runner, DraftCheck{Command: "named-checkconf -z"}, confSource,
		b.cfg.WorkDir, b.cfg.Tools.CheckConf, "-c", "-z", main.path())
	result.Checks = append(result.Checks, load)
	if err != nil || draft == nil {
		return result, err
	}
	affected := make(map[ZoneID]bool, len(draft.preview.Zones))
	for _, zone := range draft.preview.Zones {
		if zone.Declaration != DraftRemove && !zone.Declaration.IsClassic() {
			affected[zone.ID] = true
		}
	}
	for _, candidate := range zones {
		id := candidate.zone.ID
		if !affected[id] || !candidate.zone.HasStaticPrimarySource() {
			continue
		}
		check, _, err := b.checkCandidateZone(ctx, workspace, scan.directory, candidate)
		result.Checks = append(result.Checks, check)
		if err != nil {
			return result, err
		}
	}
	return result, nil
}

func (b *Instance) checkCandidateZone(ctx context.Context, workspace *candidateWorkspace, directory string, candidate candidateZone) (DraftCheck, commandResult, error) {
	format := "text"
	if candidate.raw {
		format = "raw"
	}
	id := candidate.zone.ID
	// The direct file check does not need to resolve external names.
	// The configured integrity and name checks run in named-checkconf -z or named.
	return workspace.check(ctx, b.runner, DraftCheck{Command: "named-checkzone", Zone: id},
		Source{File: candidate.master.source, Line: 1}, directory, b.cfg.Tools.CheckZone,
		"-i", "none", "-k", "ignore", "-f", format, "-c", id.Class, "--", id.Name, candidate.master.path())
}

const draftDiagnosticLimit = 32

func (c *candidateWorkspace) check(ctx context.Context, runner commandRunner, check DraftCheck, fallback Source, dir, tool string, args ...string) (DraftCheck, commandResult, error) {
	output, err := runner.runCaptured(ctx, dir, []*os.File{c.handle}, tool, args...)
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() < 0) {
		return check, commandResult{}, err
	}
	check.Passed = err == nil
	for _, stream := range []string{output.stdout, output.stderr} {
		for line := range strings.SplitSeq(stream, "\n") {
			diagnostic, ok := c.positionedDiagnostic(line)
			if ok && !slices.ContainsFunc(check.Diagnostics, func(prior DraftDiagnostic) bool {
				return prior.Source.File == diagnostic.Source.File && prior.Source.Line == diagnostic.Source.Line && prior.Message == diagnostic.Message
			}) {
				check.Diagnostics = append(check.Diagnostics, diagnostic)
				if len(check.Diagnostics) == draftDiagnosticLimit {
					return check, output, nil
				}
			}
		}
	}
	if !check.Passed && len(check.Diagnostics) == 0 {
		check.Diagnostics = append(check.Diagnostics, DraftDiagnostic{Source: fallback})
	}
	return check, output, nil
}

func (c *candidateWorkspace) positionedDiagnostic(line string) (DraftDiagnostic, bool) {
	line = strings.TrimPrefix(line, "dns_master_load: ")
	line = strings.TrimPrefix(line, "dns_rdata_fromtext: ")
	path, detail, found := strings.Cut(line, ":")
	if !found || c.files[path] == nil {
		return DraftDiagnostic{}, false
	}
	file := c.files[path]
	number, message, _ := strings.Cut(detail, ":")
	n, err := strconv.Atoi(number)
	if err != nil || n < 1 || n > file.lines {
		return DraftDiagnostic{}, false
	}
	return DraftDiagnostic{
		Source: Source{File: file.source, Line: n}, Message: safeDraftDiagnostic(strings.TrimSpace(message)),
	}, true
}

func safeDraftDiagnostic(message string) string {
	if strings.HasPrefix(message, "near '") {
		// RDATA diagnostics contain an arbitrary input token before the
		// reason. Use only a recognized reason at the end of the line.
		if end := strings.LastIndex(message, "': "); end >= 0 {
			message = message[end+3:]
		}
	}
	switch message {
	case "bad base64 encoding", "bad dotted quad", "bad hex encoding", "bad IPv6 address", "bad zone", "file not found",
		"invalid number", "not a valid number", "out of range", "permission denied",
		"syntax error", "unexpected end of input", "unknown RR type":
		return message
	}
	if strings.Contains(message, "option 'dnssec-policy ") && strings.HasSuffix(message, "' has no matching dnssec-policy config") {
		return "no matching dnssec-policy config"
	}
	for _, reason := range []string{
		"unknown option", "unknown RR type", "unexpected token", "unexpected end of input",
		"bad owner name", "bad name", "missing ';'",
	} {
		if strings.HasPrefix(message, reason+" ") || strings.HasPrefix(message, reason+":") {
			return reason
		}
	}
	return ""
}
