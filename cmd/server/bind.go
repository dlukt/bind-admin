package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/dlukt/bind-admin/internal/bind"
)

const bindSetupUsage = "Usage: server bind-setup"

func bindSetup(args []string, getenv func(string) string, output io.Writer) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		_, err := fmt.Fprintln(output, bindSetupUsage)
		return err
	}
	if len(args) != 0 {
		return errors.New(bindSetupUsage)
	}
	cfg, err := bind.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	instance, err := bind.Open(cfg)
	if err != nil {
		return err
	}
	defer instance.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(instance.Probe(ctx))
}
