package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/byteness/keyring"

	toolkeychain "github.com/MrZerone29/ipa/engine/ipatool/pkg/keychain"
)

// fileKeyring is a Keyring backed by one directory of 0600 files. It replaces
// the OS keychain (macOS Keychain / Secret Service / Windows Credential
// Manager) so that credentials travel with the portable data directory.
type fileKeyring struct {
	dir string
	mu  sync.Mutex
}

func newFileKeyring(dir string) *fileKeyring {
	return &fileKeyring{dir: dir}
}

var _ toolkeychain.Keyring = (*fileKeyring)(nil)

func (k *fileKeyring) path(key string) string {
	return filepath.Join(k.dir, sanitizeKey(key))
}

func sanitizeKey(key string) string {
	out := make([]rune, 0, len(key))

	for _, r := range key {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			out = append(out, r)
		default:
			out = append(out, '_')
		}
	}

	if len(out) == 0 {
		return "_"
	}

	return string(out)
}

func (k *fileKeyring) Get(key string) (keyring.Item, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	data, err := os.ReadFile(k.path(key))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return keyring.Item{}, keyring.ErrKeyNotFound
		}

		return keyring.Item{}, fmt.Errorf("read key %q: %w", key, err)
	}

	return keyring.Item{Key: key, Data: data, Label: KeychainServiceName}, nil
}

func (k *fileKeyring) Set(item keyring.Item) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if err := os.MkdirAll(k.dir, 0o700); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}

	path := k.path(item.Key)
	tmp := path + ".tmp"

	if err := os.WriteFile(tmp, item.Data, 0o600); err != nil {
		return fmt.Errorf("write key %q: %w", item.Key, err)
	}

	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)

		return fmt.Errorf("commit key %q: %w", item.Key, err)
	}

	return nil
}

func (k *fileKeyring) Remove(key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if err := os.Remove(k.path(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove key %q: %w", key, err)
	}

	return nil
}
