package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/dlukt/bind-admin/internal/accounts"
	"github.com/dlukt/bind-admin/internal/appconfig"
	"github.com/dlukt/bind-admin/internal/bind"
	apphttp "github.com/dlukt/bind-admin/internal/http"
	"github.com/dlukt/bind-admin/internal/journal"
)

func main() {
	if err := runCommand(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "server: %v\n", err)
		os.Exit(1)
	}
}

func runCommand(args []string, getenv func(string) string, input *os.File, output, prompt io.Writer) error {
	if len(args) == 0 {
		return run(getenv, output)
	}
	switch args[0] {
	case "bootstrap-admin":
		return bootstrapAdmin(args[1:], getenv, input, output, prompt)
	case "bind-setup":
		return bindSetup(args[1:], getenv, output)
	case "-h", "--help":
		_, err := fmt.Fprintf(output, "Usage: server\n%s\n%s\n", bootstrapUsage, bindSetupUsage)
		return err
	default:
		return errors.New("unknown command. Run server --help for usage")
	}
}

func run(getenv func(string) string, ready io.Writer) error {
	cfg, addr, err := apphttp.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	bindConfig, err := bind.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	cfg.BIND, err = bind.Open(bindConfig)
	if err != nil {
		return err
	}
	defer cfg.BIND.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := appconfig.DatabaseFromEnv(getenv)
	store, err := accounts.Open(ctx, database)
	if err != nil {
		return err
	}
	defer store.Close(context.Background())
	history, err := journal.Open(ctx, database)
	cancel()
	if err != nil {
		return err
	}
	defer history.Close()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	recovery, stopRecovery := context.WithTimeout(context.Background(), 30*time.Second)
	recovered, err := cfg.BIND.RecoverDraftActivation(recovery)
	stopRecovery()
	switch {
	case err != nil && recovered.Activation != nil:
		logger.Warn("BIND file transaction needs recovery", "unit", bindConfig.Unit, "transaction", recovered.TransactionID,
			"files", recovered.Activation.FileState, "live", recovered.Activation.Attempted,
			"steps", recovered.Activation.Recovery, "error", err)
	case err != nil:
		logger.Error("BIND file transaction state unavailable", "unit", bindConfig.Unit, "error", err)
	case recovered.Activation != nil:
		logger.Info("BIND file transaction restored", "unit", bindConfig.Unit, "transaction", recovered.TransactionID,
			"files", recovered.Activation.FileState, "live", recovered.Activation.Restored)
	}
	handler, err := apphttp.NewHandler(cfg, store, history.Recorder(logger), history.Search)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(ready, "listening on %s\n", ln.Addr()); err != nil {
		_ = ln.Close()
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// Streaming handlers added later must not reuse this write timeout.
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
