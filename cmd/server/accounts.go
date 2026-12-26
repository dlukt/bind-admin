package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/dlukt/bind-admin/internal/accounts"
	"golang.org/x/term"
)

const bootstrapUsage = "Usage: server bootstrap-admin --email EMAIL --username USERNAME"

func runCommand(args []string, getenv func(string) string, input *os.File, output, prompt io.Writer) error {
	if len(args) == 0 {
		return run(getenv, output)
	}
	switch args[0] {
	case "bootstrap-admin":
		return bootstrapAdmin(args[1:], getenv, input, output, prompt)
	case "-h", "--help":
		_, err := fmt.Fprintf(output, "Usage: server\n%s\n", bootstrapUsage)
		return err
	default:
		return errors.New("unknown command. Run server --help for usage")
	}
}

func bootstrapAdmin(args []string, getenv func(string) string, input *os.File, output, prompt io.Writer) error {
	flags := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	email := flags.String("email", "", "administrator email address")
	username := flags.String("username", "", "administrator username")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err := fmt.Fprintln(output, bootstrapUsage)
			return err
		}
		return errors.New(bootstrapUsage)
	}
	if *email == "" || *username == "" || flags.NArg() != 0 {
		return errors.New(bootstrapUsage)
	}
	password, err := readAdminPassword(input, prompt)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := accounts.Open(ctx, accounts.ConfigFromEnv(getenv))
	if err != nil {
		return err
	}
	defer store.Close(context.Background())
	if err := store.BootstrapAdmin(ctx, *email, *username, password); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, "Administrator created.")
	return err
}

func readAdminPassword(input *os.File, prompt io.Writer) (string, error) {
	if term.IsTerminal(int(input.Fd())) {
		return readTerminalPassword(int(input.Fd()), prompt)
	}
	// Auth accepts up to 1024 password bytes. Allow room for a CRLF delimiter.
	const maxBytes = 1024
	line, err := bufio.NewReaderSize(input, maxBytes+2).ReadSlice('\n')
	defer clear(line)
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", errors.New("administrator password is too long")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read administrator password: %w", err)
	}
	if bytes.HasSuffix(line, []byte("\n")) {
		line = bytes.TrimSuffix(line, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
	}
	if len(line) > maxBytes {
		return "", errors.New("administrator password is too long")
	}
	return string(line), nil
}

func readTerminalPassword(fd int, prompt io.Writer) (string, error) {
	if _, err := fmt.Fprint(prompt, "Administrator password: "); err != nil {
		return "", err
	}
	password, err := term.ReadPassword(fd)
	defer clear(password)
	_, _ = fmt.Fprintln(prompt)
	if err != nil {
		return "", fmt.Errorf("read administrator password: %w", err)
	}
	if _, err := fmt.Fprint(prompt, "Confirm password: "); err != nil {
		return "", err
	}
	confirmation, err := term.ReadPassword(fd)
	defer clear(confirmation)
	_, _ = fmt.Fprintln(prompt)
	if err != nil {
		return "", fmt.Errorf("read password confirmation: %w", err)
	}
	if !bytes.Equal(password, confirmation) {
		return "", errors.New("passwords do not match")
	}
	return string(password), nil
}
