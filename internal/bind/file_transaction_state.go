package bind

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pendingTransaction  = "pending"
	transactionVersion  = 1
	transactionManifest = "manifest.json"
)

// FileTransaction is the recovery record from before the first live rename.
// The listed digests distinguish original and installed files even if the
// process stopped immediately after a rename. The manifest is for server use.
type FileTransaction struct {
	Version    int                  `json:"version"`
	ID         string               `json:"id"`
	Files      []transactionFile    `json:"files"`
	Activation *draftActivationPlan `json:"activation,omitempty"`
}

type transactionFile struct {
	Path        string                  `json:"path"`
	Before      *transactionBackup      `json:"before,omitempty"`
	Replacement *transactionReplacement `json:"replacement,omitempty"`
}

type transactionBackup struct {
	Name     string       `json:"name"`
	SHA256   string       `json:"sha256"`
	Metadata fileMetadata `json:"metadata"`
}

type transactionReplacement struct {
	Stage  string `json:"stage"`
	SHA256 string `json:"sha256"`
}

// PendingFileTransaction reads this instance's open recovery record from disk.
func (b *Instance) PendingFileTransaction() (*FileTransaction, error) {
	state, err := b.openFileTransactionState(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer state.Close()
	return readPendingFileTransaction(state)
}

func (b *Instance) openFileTransactionState(create bool) (*os.Root, error) {
	state, err := os.OpenRoot(b.cfg.StateDir)
	if err != nil {
		return nil, err
	}
	defer state.Close()

	name := "bind-transactions-" + b.cfg.Unit
	if !create {
		// Read-only startup needs no transaction directory on a new install.
		if _, err := state.Lstat(name); err != nil {
			return nil, err
		}
	}
	if err := checkStateRoot(state); err != nil {
		return nil, err
	}
	if create {
		if err := state.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		// The store itself must survive before a recovery record can rely on it.
		if err := syncDirectory(state); err != nil {
			return nil, err
		}
	}
	store, err := state.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	if err := checkStateRoot(store); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// A persistent lock inode lets independent handles and app processes use
// the same lock for a configured unit. Closing the descriptor releases it.
func lockFileTransactions(ctx context.Context, state *os.Root) (*os.File, error) {
	lock, err := state.OpenFile("lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	for ctx.Err() == nil {
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return lock, nil
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			select {
			case <-ctx.Done():
			case <-time.After(25 * time.Millisecond):
			}
		default:
			_ = lock.Close()
			return nil, err
		}
	}
	_ = lock.Close()
	return nil, ctx.Err()
}

func readPendingFileTransaction(state *os.Root) (*FileTransaction, error) {
	info, err := state.Lstat(pendingTransaction)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errPathType
	}
	// Pin the directory so a concurrently completed operation can be
	// archived without changing the manifest that startup is reading.
	pending, err := state.OpenRoot(pendingTransaction)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer pending.Close()
	data, err := pending.ReadFile(transactionManifest)
	if err != nil {
		return nil, err
	}
	var record FileTransaction
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, err
	}
	if record.Version != transactionVersion || !strings.HasPrefix(record.ID, "tx-") || len(record.Files) == 0 {
		return nil, errors.New("invalid file transaction manifest")
	}
	return &record, nil
}

func writePrivateFile(dir *os.Root, name string, write func(io.Writer) error) error {
	file, err := dir.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = write(file)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func syncDirectory(dir *os.Root) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
