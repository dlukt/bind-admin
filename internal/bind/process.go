package bind

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrOutputLimit = errors.New("BIND command output limit exceeded")
	errVersion     = errors.New("unrecognized BIND version")
	errUsage       = errors.New("unrecognized rndc help output")
)

var defaultRunner = commandRunner{
	timeout:     5 * time.Second,
	outputLimit: 64 << 10,
}

type commandRunner struct {
	timeout     time.Duration
	outputLimit int
}

type commandResult struct {
	stdout string
	stderr string
}

func (r commandRunner) run(ctx context.Context, dir, program string, args ...string) (commandResult, error) {
	result, err := r.runCaptured(ctx, dir, nil, program, args...)
	if err != nil {
		return commandResult{}, err
	}
	return result, nil
}

// runCaptured leaves bounded diagnostics available after a nonzero exit. Its
// caller must project the output before returning it to any other layer.
func (r commandRunner) runCaptured(ctx context.Context, dir string, files []*os.File, program string, args ...string) (commandResult, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = dir
	cmd.ExtraFiles = files
	// Use a stable locale and keep the service environment out of subprocesses.
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = 100 * time.Millisecond
	output := &commandOutput{remaining: r.outputLimit}
	cmd.Stdout = outputWriter{output: output, buffer: &output.stdout}
	cmd.Stderr = outputWriter{output: output, buffer: &output.stderr}

	err := cmd.Run()
	if err != nil && ctx.Err() != nil {
		return commandResult{}, ctx.Err()
	}
	if output.exceeded {
		return commandResult{}, ErrOutputLimit
	}
	return commandResult{stdout: output.stdout.String(), stderr: output.stderr.String()}, err
}

type commandOutput struct {
	mu        sync.Mutex
	stdout    bytes.Buffer
	stderr    bytes.Buffer
	remaining int
	exceeded  bool
}

type outputWriter struct {
	output *commandOutput
	buffer *bytes.Buffer
}

func (w outputWriter) Write(data []byte) (int, error) {
	out := w.output
	out.mu.Lock()
	defer out.mu.Unlock()

	n := min(len(data), out.remaining)
	_, _ = w.buffer.Write(data[:n])
	out.remaining -= n
	out.exceeded = out.exceeded || n < len(data)
	return len(data), nil
}

// Status requests the status of the configured RNDC connection.
func (b *Instance) Status(ctx context.Context) (string, error) {
	return b.runRNDC(ctx, "status")
}

func (b *Instance) runRNDC(ctx context.Context, command ...string) (string, error) {
	result, err := b.captureRNDC(ctx, command...)
	if err != nil {
		return "", err
	}
	return result.stdout, nil
}

func (b *Instance) captureRNDC(ctx context.Context, command ...string) (commandResult, error) {
	cfg := b.cfg.RNDC
	dir := "/"
	var args []string
	if cfg.ConfigFile != "" {
		if err := checkRNDCFile(cfg.ConfigFile); err != nil {
			return commandResult{}, err
		}
		dir = filepath.Dir(cfg.ConfigFile)
		args = append(args, "-c", cfg.ConfigFile)
	}
	if cfg.KeyFile != "" {
		if err := checkRNDCFile(cfg.KeyFile); err != nil {
			return commandResult{}, err
		}
		args = append(args, "-k", cfg.KeyFile)
	}
	if cfg.Server != "" {
		args = append(args, "-s", cfg.Server)
	}
	if cfg.Port != 0 {
		args = append(args, "-p", strconv.Itoa(int(cfg.Port)))
	}
	return b.runner.runCaptured(ctx, dir, nil, b.cfg.Tools.RNDC, append(args, command...)...)
}

func checkRNDCFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errPathType
	}
	return nil
}

var versionLine = regexp.MustCompile(`^(?:BIND )?(9\.[0-9]+\.[0-9]+[a-zA-Z0-9.+~_-]*)(?:[ \t]|$)`)

func (b *Instance) toolVersion(ctx context.Context, program string) (string, error) {
	out, err := b.runner.run(ctx, "/", program, "-v")
	if err != nil {
		return "", err
	}
	match := versionLine.FindStringSubmatch(strings.TrimSpace(out.stdout))
	if len(match) == 0 {
		return "", errVersion
	}
	return match[1], nil
}
