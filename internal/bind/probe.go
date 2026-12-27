package bind

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

// ProbeCheck describes a prerequisite without exposing command diagnostics
// or snippets of the server configuration.
type ProbeCheck struct {
	Available bool   `json:"available"`
	Problem   string `json:"problem,omitempty"`
}

type PathProbe struct {
	Path string `json:"path,omitempty"`
	ProbeCheck
}

type ToolProbe struct {
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	ProbeCheck
}

type ProbeTools struct {
	Named     ToolProbe `json:"named"`
	CheckConf ToolProbe `json:"namedCheckconf"`
	CheckZone ToolProbe `json:"namedCheckzone"`
	RNDC      ToolProbe `json:"rndc"`
}

type Capabilities struct {
	ReadConfiguration  bool `json:"readConfiguration"`
	CheckConfiguration bool `json:"checkConfiguration"`
	CheckZone          bool `json:"checkZone"`
	ControlStatus      bool `json:"controlStatus"`
	WriteManagedZones  bool `json:"writeManagedZones"`
	StoreAppState      bool `json:"storeAppState"`
}

type ProbeReport struct {
	Unit            string        `json:"unit"`
	MainConfig      PathProbe     `json:"mainConfig"`
	InitialWorkDir  string        `json:"initialWorkingDirectory"`
	WorkingDir      PathProbe     `json:"workingDirectory"`
	ReadRoots       []PathProbe   `json:"readRoots"`
	WriteRoots      []PathProbe   `json:"writeRoots"`
	ManagedZonesDir PathProbe     `json:"managedZonesDirectory"`
	StateDir        PathProbe     `json:"stateDirectory"`
	Tools           ProbeTools    `json:"tools"`
	Control         ProbeCheck    `json:"control"`
	Capabilities    Capabilities  `json:"capabilities"`
	Systemd         SystemdStatus `json:"systemd"`
}

func (b *Instance) Probe(ctx context.Context) ProbeReport {
	cfg := b.cfg
	mainFile, _, mainErr := b.OpenRead(cfg.WorkDir, cfg.MainConfig)
	if mainErr == nil {
		mainErr = mainFile.Close()
	}

	workDir, workErr := b.WorkingDirectory(ctx)
	if workErr == nil {
		path, err := b.read.resolve(cfg.WorkDir, workDir)
		workErr = err
		if workErr == nil {
			workErr = accessResolvedDir(path, unix.X_OK)
		}
	}
	writePath, writeErr := b.write.resolve(cfg.WorkDir, cfg.ManagedZonesDir)
	if writeErr == nil {
		writeErr = accessResolvedDir(writePath, unix.W_OK|unix.X_OK)
	}

	rndc := b.probeRNDC(ctx)
	control := ProbeCheck{Problem: "rndc is unavailable"}
	if rndc.Available {
		_, err := b.Status(ctx)
		control = probeCheck(err)
	}
	report := ProbeReport{
		Unit:            cfg.Unit,
		MainConfig:      PathProbe{Path: cfg.MainConfig, ProbeCheck: probeCheck(mainErr)},
		InitialWorkDir:  cfg.WorkDir,
		WorkingDir:      PathProbe{Path: workDir, ProbeCheck: probeCheck(workErr)},
		ReadRoots:       b.read.probe(unix.R_OK | unix.X_OK),
		WriteRoots:      b.write.probe(unix.W_OK | unix.X_OK),
		ManagedZonesDir: PathProbe{Path: cfg.ManagedZonesDir, ProbeCheck: probeCheck(writeErr)},
		StateDir:        PathProbe{Path: cfg.StateDir, ProbeCheck: probeCheck(checkStateDir(cfg.StateDir))},
		Tools: ProbeTools{
			Named:     b.probeVersion(ctx, cfg.Tools.Named),
			CheckConf: b.probeVersion(ctx, cfg.Tools.CheckConf),
			CheckZone: b.probeVersion(ctx, cfg.Tools.CheckZone),
			RNDC:      rndc,
		},
		Control: control,
		Systemd: b.SystemdStatus(ctx, true),
	}
	report.Capabilities = Capabilities{
		ReadConfiguration:  report.MainConfig.Available && report.WorkingDir.Available,
		CheckConfiguration: report.MainConfig.Available && report.WorkingDir.Available && report.Tools.CheckConf.Available,
		CheckZone:          report.Tools.CheckZone.Available,
		ControlStatus:      report.Control.Available,
		WriteManagedZones:  report.ManagedZonesDir.Available,
		StoreAppState:      report.StateDir.Available,
	}
	return report
}

func (b *Instance) probeVersion(ctx context.Context, program string) ToolProbe {
	version, err := b.toolVersion(ctx, program)
	return ToolProbe{Path: program, Version: version, ProbeCheck: probeCheck(err)}
}

func (b *Instance) probeRNDC(ctx context.Context) ToolProbe {
	_, err := b.rndcHelp(ctx)
	return ToolProbe{Path: b.cfg.Tools.RNDC, ProbeCheck: probeCheck(err)}
}

func (b *Instance) rndcHelp(ctx context.Context) (string, error) {
	out, err := b.runner.run(ctx, "/", b.cfg.Tools.RNDC, "-h")
	if err == nil && !strings.HasPrefix(out.stderr, "Usage: rndc ") {
		err = errUsage
	}
	return out.stderr, err
}

func (roots rootSet) probe(mode uint32) []PathProbe {
	probes := make([]PathProbe, 0, len(roots))
	for _, root := range roots {
		err := root.err
		if err == nil {
			err = directoryAccess(root.dir, mode)
		}
		probes = append(probes, PathProbe{Path: root.path, ProbeCheck: probeCheck(err)})
	}
	return probes
}

func accessResolvedDir(path resolvedPath, mode uint32) error {
	dir, err := path.openDir()
	if err != nil {
		return err
	}
	defer dir.Close()
	return directoryAccess(dir, mode)
}

func directoryAccess(dir *os.Root, mode uint32) error {
	file, err := dir.OpenFile(".", unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	return unix.Faccessat(int(file.Fd()), ".", mode, unix.AT_EACCESS)
}

var errStateMode = errors.New("state directory permissions allow access by other users")

func checkStateDir(path string) error {
	dir, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return checkStateRoot(dir)
}

func checkStateRoot(dir *os.Root) error {
	info, err := dir.Stat(".")
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errStateMode
	}
	return directoryAccess(dir, unix.R_OK|unix.W_OK|unix.X_OK)
}

func probeCheck(err error) ProbeCheck {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return ProbeCheck{Available: true}
	case errors.Is(err, fs.ErrNotExist):
		return ProbeCheck{Problem: "path does not exist"}
	case errors.Is(err, fs.ErrPermission), errors.Is(err, unix.EROFS):
		return ProbeCheck{Problem: "permission denied"}
	case errors.Is(err, context.DeadlineExceeded):
		return ProbeCheck{Problem: "probe deadline exceeded"}
	case errors.Is(err, context.Canceled):
		return ProbeCheck{Problem: "probe canceled"}
	case errors.Is(err, ErrOutsideRoots),
		errors.Is(err, errConfigSyntax), errors.Is(err, errIncludeCycle),
		errors.Is(err, errConfigLimit), errors.Is(err, errSymlinkLimit),
		errors.Is(err, errPathType), errors.Is(err, errStateMode),
		errors.Is(err, ErrOutputLimit), errors.Is(err, errVersion), errors.Is(err, errUsage):
		// Directory resolution adds the source file and line to these errors.
		return ProbeCheck{Problem: err.Error()}
	case errors.As(err, &exit):
		return ProbeCheck{Problem: "command failed"}
	default:
		return ProbeCheck{Problem: "prerequisite unavailable"}
	}
}
