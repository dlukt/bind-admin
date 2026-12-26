package bind

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

const (
	systemctlPath = "/usr/bin/systemctl"
	sudoPath      = "/usr/bin/sudo"
)

type ServiceAction string

const (
	StartService   ServiceAction = "start"
	StopService    ServiceAction = "stop"
	RestartService ServiceAction = "restart"
)

var serviceActions = [...]ServiceAction{StartService, StopService, RestartService}

type SystemdProblem string

const (
	SystemdUnavailable       SystemdProblem = "unavailable"
	SystemdUnitNotLoaded     SystemdProblem = "unit_not_loaded"
	SystemdAccountRequired   SystemdProblem = "account_required"
	SystemdSudoUnavailable   SystemdProblem = "sudo_unavailable"
	SystemdDelegationMissing SystemdProblem = "delegation_missing"
	SystemdActionUnsupported SystemdProblem = "action_unsupported"
	SystemdProbeTimedOut     SystemdProblem = "probe_timeout"
	SystemdActionUnconfirmed SystemdProblem = "action_unconfirmed"
	SystemdActionFailed      SystemdProblem = "action_failed"
)

type SystemdActionStatus struct {
	Action    ServiceAction  `json:"action"`
	Available bool           `json:"available"`
	Problem   SystemdProblem `json:"problem,omitempty"`
}

type SystemdStatus struct {
	Unit        string                `json:"unit"`
	LoadState   string                `json:"loadState,omitempty"`
	ActiveState string                `json:"activeState,omitempty"`
	SubState    string                `json:"subState,omitempty"`
	Problem     SystemdProblem        `json:"problem,omitempty"`
	Actions     []SystemdActionStatus `json:"actions,omitempty"`
	canStart    bool
	canStop     bool
}

func (b *Instance) ServiceUnit() string {
	return b.cfg.Unit
}

// SystemdStatus reads the installed unit independently of RNDC or delegation.
// The optional delegation checks only list permissions for the exact commands.
func (b *Instance) SystemdStatus(ctx context.Context, checkDelegation bool) SystemdStatus {
	ctx, cancel := context.WithTimeout(ctx, b.runner.timeout)
	defer cancel()
	status := b.observeSystemd(ctx)
	if checkDelegation {
		for _, action := range serviceActions {
			problem := b.serviceActionProblem(ctx, status, action)
			status.Actions = append(status.Actions, SystemdActionStatus{
				Action: action, Available: problem == "", Problem: problem,
			})
		}
	}
	return status
}

func (b *Instance) observeSystemd(ctx context.Context) SystemdStatus {
	out, err := b.runner.run(ctx, "/", systemctlPath, "--system", "--no-ask-password", "--no-pager",
		"show", "--property=LoadState,ActiveState,SubState,CanStart,CanStop", "--", b.cfg.Unit)
	if err != nil {
		return SystemdStatus{Unit: b.cfg.Unit, Problem: systemdProbeProblem(err, SystemdUnavailable)}
	}
	return parseSystemdStatus(b.cfg.Unit, out.stdout)
}

var systemdState = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

func parseSystemdStatus(unit, output string) SystemdStatus {
	properties := make(map[string]string, 5)
	for line := range strings.SplitSeq(output, "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			properties[key] = value
		}
	}
	status := SystemdStatus{
		Unit: unit, LoadState: properties["LoadState"], ActiveState: properties["ActiveState"], SubState: properties["SubState"],
		canStart: properties["CanStart"] == "yes", canStop: properties["CanStop"] == "yes",
	}
	if !systemdState.MatchString(status.LoadState) || !systemdState.MatchString(status.ActiveState) || !systemdState.MatchString(status.SubState) {
		return SystemdStatus{Unit: unit, Problem: SystemdUnavailable}
	}
	if status.LoadState != "loaded" {
		status.Problem = SystemdUnitNotLoaded
	}
	return status
}

// ControlSystemd runs a job for the configured unit after rechecking its
// prerequisites. No command, unit, or systemctl option comes from the request.
func (b *Instance) ControlSystemd(ctx context.Context, action ServiceAction) SystemdProblem {
	if problem := b.serviceActionProblem(ctx, b.observeSystemd(ctx), action); problem != "" {
		return problem
	}
	_, err := b.runner.run(ctx, "/", sudoPath, sudoArguments(b.serviceCommand(action), false)...)
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.Is(err, ErrOutputLimit):
		return SystemdActionUnconfirmed
	default:
		return SystemdActionFailed
	}
}

func (b *Instance) serviceActionProblem(ctx context.Context, status SystemdStatus, action ServiceAction) SystemdProblem {
	if status.Problem != "" {
		return status.Problem
	}
	var supported bool
	switch action {
	case StartService:
		supported = status.canStart
	case StopService:
		supported = status.canStop
	case RestartService:
		supported = status.canStart && status.canStop
	}
	if !supported {
		return SystemdActionUnsupported
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return SystemdAccountRequired
	}
	command := b.serviceCommand(action)
	out, err := b.runner.run(ctx, "/", sudoPath, sudoArguments(command, true)...)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
		return SystemdSudoUnavailable
	case err != nil:
		return systemdProbeProblem(err, SystemdDelegationMissing)
	case !sudoDelegatesCommand(out.stdout, command):
		return SystemdDelegationMissing
	default:
		return ""
	}
}

func (b *Instance) serviceCommand(action ServiceAction) []string {
	return []string{systemctlPath, "--system", "--no-ask-password", "--no-pager", "--job-mode", "fail", string(action), "--", b.cfg.Unit}
}

func sudoArguments(command []string, list bool) []string {
	args := []string{"-n", "-k", "-u", "root"}
	if list {
		args = append(args, "-ll")
	}
	return append(append(args, "--"), command...)
}

var sudoersCommandEscapes = strings.NewReplacer(`\`, `\\`, `:`, `\:`)

func sudoDelegatesCommand(output string, command []string) bool {
	// The sudoers verbose list prints the matching rule and command in the C
	// locale. Listing alone can succeed for a broader rule or a PASSWD rule.
	commandLine := strings.Join(command, " ")
	literalRule := sudoersCommandEscapes.Replace(commandLine)
	var exact, matched, noPassword, noSetenv bool
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == literalRule:
			exact = true
		case line == "Matched: "+commandLine:
			matched = true
		default:
			if options, ok := strings.CutPrefix(line, "Options:"); ok {
				for option := range strings.SplitSeq(options, ",") {
					switch strings.TrimSpace(option) {
					case "!authenticate":
						noPassword = true
					case "!setenv":
						noSetenv = true
					}
				}
			}
		}
	}
	return exact && matched && noPassword && noSetenv
}

func systemdProbeProblem(err error, fallback SystemdProblem) SystemdProblem {
	if errors.Is(err, context.DeadlineExceeded) {
		return SystemdProbeTimedOut
	}
	return fallback
}
