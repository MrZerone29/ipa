// Package portable resolves the single, shared data directory used by every
// component of the tool. By default it lives next to the executable
// (<exe-dir>/data) so a copied .exe / binary carries its config, cookies,
// credentials, downloads and decrypted output with it. The IPA_DATA_DIR
// environment variable overrides the location.
package portable

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DataDirName is the data directory created next to the executable.
	DataDirName = "data"
	// EnvDataDir overrides the data directory location.
	EnvDataDir = "IPA_DATA_DIR"
)

// Layout lists every directory the tool keeps inside the data root.
type Layout struct {
	Root        string
	Config      string
	Cookies     string
	Credentials string
	Cache       string
	Downloads   string
	Decrypted   string
	Uploads     string
	Exports     string
	Logs        string
	Web         string
}

// Subdirectories relative to the data root. They are also served by the web UI
// file browser, so every path a user can pick stays inside the root.
const (
	DirDownloads = "downloads"
	DirDecrypted = "decrypted"
	DirUploads   = "uploads"
	DirExports   = "exports"
	DirLogs      = "logs"
	DirCache     = "cache"
	DirConfig    = "config"
)

// Resolve returns the data root: $IPA_DATA_DIR when set, otherwise
// <directory of the running executable>/data.
func Resolve() (string, error) {
	if dir := os.Getenv(EnvDataDir); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", EnvDataDir, err)
		}

		return abs, nil
	}

	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}

	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}

	return filepath.Join(filepath.Dir(exe), DataDirName), nil
}

// Prepare resolves the data root and creates the full directory layout.
func Prepare() (Layout, error) {
	root, err := Resolve()
	if err != nil {
		return Layout{}, err
	}

	return PrepareAt(root)
}

// PrepareAt creates the directory layout under an explicit root.
func PrepareAt(root string) (Layout, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return Layout{}, fmt.Errorf("resolve data root: %w", err)
	}

	l := Layout{
		Root:        abs,
		Config:      filepath.Join(abs, DirConfig),
		Cookies:     filepath.Join(abs, "cookies"),
		Credentials: filepath.Join(abs, "credentials"),
		Cache:       filepath.Join(abs, DirCache),
		Downloads:   filepath.Join(abs, DirDownloads),
		Decrypted:   filepath.Join(abs, DirDecrypted),
		Uploads:     filepath.Join(abs, DirUploads),
		Exports:     filepath.Join(abs, DirExports),
		Logs:        filepath.Join(abs, DirLogs),
		Web:         filepath.Join(abs, "web"),
	}

	for _, dir := range []string{
		l.Root, l.Config, l.Cookies, l.Credentials, l.Cache,
		l.Downloads, l.Decrypted, l.Uploads, l.Exports, l.Logs, l.Web,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return Layout{}, fmt.Errorf("create %s: %w", dir, err)
		}
	}

	return l, nil
}

// Inside reports whether path is the root itself or a descendant of it. The
// web UI uses it to reject traversal outside the data directory.
func (l Layout) Inside(path string) bool {
	rel, err := filepath.Rel(filepath.Clean(l.Root), filepath.Clean(path))
	if err != nil {
		return false
	}

	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

// Relative names a file for the web UI: the path relative to the data root
// with forward slashes, or the absolute path when it lies outside the root.
func (l Layout) Relative(path string) string {
	if !l.Inside(path) {
		return filepath.ToSlash(path)
	}

	rel, err := filepath.Rel(l.Root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}

	return filepath.ToSlash(rel)
}

// ResolveUserPath maps a user supplied path (relative to the data root, or
// absolute) to a cleaned absolute path and reports whether it stays inside
// the data root.
func (l Layout) ResolveUserPath(path string) (string, bool) {
	if path == "" {
		return "", false
	}

	if !filepath.IsAbs(path) {
		path = filepath.Join(l.Root, path)
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false
	}

	return abs, l.Inside(abs)
}
