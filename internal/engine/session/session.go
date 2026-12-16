// Package session owns the single App Store session shared by the whole
// process: the Apple account config, the persistent cookie jar, the encrypted
// keychain and the two App Store clients built on top of them (one per
// upstream engine).
package session

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	cookiejar "github.com/juju/persistent-cookiejar"

	decstore "github.com/MrZerone29/ipa/engine/ipadecrypt/app/appstore"
	decconfig "github.com/MrZerone29/ipa/engine/ipadecrypt/app/config"
	toolappstore "github.com/MrZerone29/ipa/engine/ipatool/pkg/appstore"
	toolkeychain "github.com/MrZerone29/ipa/engine/ipatool/pkg/keychain"
	toolmachine "github.com/MrZerone29/ipa/engine/ipatool/pkg/util/machine"
	toolos "github.com/MrZerone29/ipa/engine/ipatool/pkg/util/operatingsystem"

	"github.com/MrZerone29/ipa/internal/portable"
)

// KeychainServiceName scopes the file-backed keychain inside the data
// directory. It is shared by every engine so one login serves all of them.
const KeychainServiceName = "ipa-auth.service"

// Session is the process-wide App Store state. It is safe for concurrent use.
type Session struct {
	layout portable.Layout

	mu     sync.Mutex
	cfg    *decconfig.Config
	paths  *decconfig.Paths
	jar    *cookiejar.Jar
	store  *decstore.Client
	tool   toolappstore.AppStore
	stage  string
	loaded bool

	// cacheMu guards versionCache: per bundle ID, resolved version metadata
	// mirrored to the versions cache file on disk.
	cacheMu      sync.Mutex
	versionCache map[string]map[string]VersionInfo
}

// Open prepares the session on top of a data layout. It creates the cookie
// jar and loads the persisted Apple account, if any.
func Open(layout portable.Layout) (*Session, error) {
	paths, err := decconfig.NewPaths(layout.Root)
	if err != nil {
		return nil, err
	}

	cfg, err := decconfig.Load(paths.ConfigPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load config: %w", err)
		}

		cfg = decconfig.New(paths.ConfigPath())
	}

	jar, err := cookiejar.New(&cookiejar.Options{
		Filename: filepath.Join(layout.Cookies, "cookies"),
	})
	if err != nil {
		return nil, fmt.Errorf("open cookie jar: %w", err)
	}

	s := &Session{layout: layout, cfg: cfg, paths: paths, jar: jar, loaded: true}

	s.store = decstore.NewWithJar(jar, layout.Cookies)

	ring := toolkeychain.New(toolkeychain.Args{
		Keyring: newFileKeyring(filepath.Join(layout.Credentials, "keychain")),
		Label:   KeychainServiceName,
	})

	osDeps := toolos.New()

	s.tool = toolappstore.NewAppStore(toolappstore.Args{
		Keychain:        ring,
		CookieJar:       NewSharedCookieJar(jar),
		OperatingSystem: osDeps,
		Machine:         toolmachine.New(toolmachine.Args{OS: osDeps}),
	})

	return s, nil
}

// Config returns the live account config. Callers must not retain it across a
// Login; use Account for the current snapshot.
func (s *Session) Config() *decconfig.Config {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.cfg
}

// Paths returns the decryption path layout rooted at the data directory.
func (s *Session) Paths() *decconfig.Paths {
	return s.paths
}

// Jar returns the shared cookie jar.
func (s *Session) Jar() *cookiejar.Jar {
	return s.jar
}

// Store returns the ipadecrypt-engine App Store client.
func (s *Session) Store() *decstore.Client {
	return s.store
}

// Tool returns the ipatool-engine App Store client.
func (s *Session) Tool() toolappstore.AppStore {
	return s.tool
}

// Layout returns the data directory layout.
func (s *Session) Layout() portable.Layout {
	return s.layout
}
