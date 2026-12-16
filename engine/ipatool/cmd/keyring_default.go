//go:build !ios && !linux

package cmd

import (
	"github.com/byteness/keyring"
	"github.com/MrZerone29/ipa/engine/ipatool/pkg/keychain"
)

func openKeyring(config keyring.Config) (keychain.Keyring, error) {
	return keyring.Open(config) //nolint:wrapcheck
}
