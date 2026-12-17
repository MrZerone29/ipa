// Package update checks the project's GitHub releases for a newer build and
// replaces the running executable with it. The new binary is downloaded to a
// temp directory and verified before the old executable is removed and the new
// one moved into its place.
package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// Owner and Repo identify where releases are published.
	Owner = "MrZerone29"
	Repo  = "ipa"

	// APIBase is the GitHub REST endpoint; tests point it at a local server.
	APIBase = "https://api.github.com"
	// DownloadBase serves release assets.
	DownloadBase = "https://github.com"
)

// Release is the subset of the GitHub release payload the updater needs.
type Release struct {
	Tag        string  `json:"tag_name"`
	Name       string  `json:"name"`
	HTMLURL    string  `json:"html_url"`
	Published  string  `json:"published_at"`
	Prerelease bool    `json:"prerelease"`
	Draft      bool    `json:"draft"`
	Assets     []Asset `json:"assets"`
	Body       string  `json:"body"`
}

// Asset is one downloadable file attached to a release.
type Asset struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	DownloadURL string `json:"browser_download_url"`
}

// AssetName is the release asset for a platform, matching the release
// workflow's naming (ipa-<goos>-<goarch>[.exe]).
func AssetName() string {
	name := fmt.Sprintf("ipa-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}

	return name
}

// Asset finds this platform's binary in the release.
func (r Release) Asset() (Asset, bool) {
	want := AssetName()
	for _, a := range r.Assets {
		if a.Name == want {
			return a, true
		}
	}

	return Asset{}, false
}

// ChecksumURL returns the download URL of the release's checksums file.
func (r Release) ChecksumURL() string {
	for _, a := range r.Assets {
		if a.Name == "checksums.txt" {
			return a.DownloadURL
		}
	}

	return ""
}

// ParseVersion splits a "v1.2.3" tag into numbers. A leading v is optional and
// missing components count as zero. Build metadata and a pre-release suffix
// are ignored ("v5.1" and "v5.1.0" are equal; "v5.1-rc1" is still 5.1.0).
func ParseVersion(tag string) (major, minor, patch int, ok bool) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tag), "v"))
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}

	if s == "" {
		return 0, 0, 0, false
	}

	parts := strings.Split(s, ".")
	nums := make([]int, 3)
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return 0, 0, 0, false
		}

		nums[i] = n
	}

	return nums[0], nums[1], nums[2], true
}

// CompareVersions orders two tags: -1 when a is older, 0 when equal, 1 when a
// is newer. Unparseable tags compare equal so nothing is ever judged newer.
func CompareVersions(a, b string) int {
	amaj, amin, apat, aok := ParseVersion(a)
	bmaj, bmin, bpat, bok := ParseVersion(b)
	if !aok || !bok {
		return 0
	}

	as := []int{amaj, amin, apat}
	bs := []int{bmaj, bmin, bpat}

	for i := range as {
		if as[i] < bs[i] {
			return -1
		}

		if as[i] > bs[i] {
			return 1
		}
	}

	return 0
}

// IsDev reports whether version is the un-stamped build ("dev" or empty), in
// which case a release is always considered newer.
func IsDev(version string) bool {
	v := strings.TrimSpace(version)

	return v == "" || v == "dev"
}

// Updater checks releases and installs them.
type Updater struct {
	// Current is the running build's version (server.Version).
	Current string
	// HTTP defaults to a client with a 30s timeout.
	HTTP *http.Client
	// Executable defaults to os.Executable(). Tests point it at a copy.
	Executable func() (string, error)
	// TempDir overrides where the download is staged (default os.TempDir()).
	TempDir string
	// APIBase and DownloadBase override the GitHub endpoints in tests.
	APIBase      string
	DownloadBase string
}

func (u *Updater) httpClient() *http.Client {
	if u.HTTP != nil {
		return u.HTTP
	}

	return &http.Client{Timeout: 30 * time.Second}
}

func (u *Updater) apiBase() string {
	if u.APIBase != "" {
		return strings.TrimRight(u.APIBase, "/")
	}

	return APIBase
}

func (u *Updater) executable() (string, error) {
	get := u.Executable
	if get == nil {
		get = os.Executable
	}

	exe, err := get()
	if err != nil {
		return "", fmt.Errorf("locate executable: %w", err)
	}

	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}

	return exe, nil
}

// Latest fetches the newest published release. Pre-releases are skipped and
// draft releases are not visible to the unauthenticated API.
func (u *Updater) Latest(ctx context.Context) (Release, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/releases/latest", u.apiBase(), Owner, Repo)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Release{}, err
	}

	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ipa-updater")

	res, err := u.httpClient().Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("check for updates: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("check for updates: GitHub returned %s", res.Status)
	}

	var rel Release
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&rel); err != nil {
		return Release{}, fmt.Errorf("check for updates: %w", err)
	}

	if rel.Draft || rel.Prerelease {
		return Release{}, errors.New("check for updates: no published release")
	}

	return rel, nil
}

// Check reports the latest release and whether it is newer than Current.
func (u *Updater) Check(ctx context.Context) (Release, bool, error) {
	rel, err := u.Latest(ctx)
	if err != nil {
		return Release{}, false, err
	}

	available := IsDev(u.Current) || CompareVersions(rel.Tag, u.Current) > 0

	return rel, available, nil
}

// Result describes an applied update.
type Result struct {
	From    string // replaced version
	To      string // installed release tag
	Exe     string // path of the replaced executable
	Asset   string // downloaded asset name
	Bytes   int64  // size of the downloaded binary
	TempDir string // staging directory (removed afterwards)
}

// Apply downloads the latest release's binary for this platform, verifies it
// and swaps it in for the running executable. It refuses when no newer release
// exists unless force is set.
func (u *Updater) Apply(ctx context.Context, force bool) (Result, error) {
	rel, available, err := u.Check(ctx)
	if err != nil {
		return Result{}, err
	}

	if !available && !force {
		return Result{}, fmt.Errorf("already up to date (%s)", u.Current)
	}

	asset, ok := rel.Asset()
	if !ok {
		return Result{}, fmt.Errorf("release %s has no build for %s/%s (%s)", rel.Tag, runtime.GOOS, runtime.GOARCH, AssetName())
	}

	exe, err := u.executable()
	if err != nil {
		return Result{}, err
	}

	tempDir := u.TempDir
	if tempDir == "" {
		tempDir = os.TempDir()
	}

	stageDir, err := os.MkdirTemp(tempDir, "ipa-update-")
	if err != nil {
		return Result{}, fmt.Errorf("create temp dir: %w", err)
	}

	res := Result{From: u.Current, To: rel.Tag, Exe: exe, Asset: asset.Name, TempDir: stageDir}

	defer func() { _ = os.RemoveAll(stageDir) }()

	staged := filepath.Join(stageDir, "ipa")
	if runtime.GOOS == "windows" {
		staged += ".exe"
	}

	n, err := u.download(ctx, asset.DownloadURL, staged)
	if err != nil {
		return Result{}, err
	}

	res.Bytes = n

	sum, err := u.expectedSum(ctx, rel, asset.Name)
	if err != nil {
		return Result{}, err
	}

	if sum != "" {
		got, err := fileSHA256(staged)
		if err != nil {
			return Result{}, err
		}

		if !strings.EqualFold(got, sum) {
			return Result{}, fmt.Errorf("checksum mismatch for %s: got %s, want %s", asset.Name, got, sum)
		}
	}

	if err := os.Chmod(staged, 0o755); err != nil && runtime.GOOS != "windows" {
		return Result{}, fmt.Errorf("chmod staged binary: %w", err)
	}

	if err := swap(staged, exe); err != nil {
		return Result{}, err
	}

	return res, nil
}

// expectedSum fetches checksums.txt for the release, when present, and returns
// the hash for asset, or "" when the release publishes no checksums.
func (u *Updater) expectedSum(ctx context.Context, rel Release, asset string) (string, error) {
	url := rel.ChecksumURL()
	if url == "" {
		return "", nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}

	req.Header.Set("User-Agent", "ipa-updater")

	res, err := u.httpClient().Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch checksums: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fetch checksums: %s", res.Status)
	}

	sc := bufio.NewScanner(io.LimitReader(res.Body, 1<<20))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == asset {
			return fields[0], nil
		}
	}

	return "", fmt.Errorf("checksums.txt has no entry for %s", asset)
}

func (u *Updater) download(ctx context.Context, url, dest string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}

	req.Header.Set("User-Agent", "ipa-updater")

	res, err := u.httpClient().Do(req)
	if err != nil {
		return 0, fmt.Errorf("download: %w", err)
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("download: %s", res.Status)
	}

	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return 0, fmt.Errorf("download: %w", err)
	}

	n, copyErr := io.Copy(f, res.Body)
	closeErr := f.Close()

	if copyErr != nil {
		return n, fmt.Errorf("download: %w", copyErr)
	}

	if closeErr != nil {
		return n, fmt.Errorf("download: %w", closeErr)
	}

	return n, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// swap replaces exe with staged. A rename over the running binary works on
// Unix; Windows locks the running .exe, so there the old file is renamed aside
// (deletion happens on the next start), then the new binary is moved in.
func swap(staged, exe string) error {
	if runtime.GOOS == "windows" {
		old := exe + ".old"

		_ = os.Remove(old)

		if err := os.Rename(exe, old); err != nil {
			return fmt.Errorf("replace %s: close the running program and retry: %w", filepath.Base(exe), err)
		}

		if err := os.Rename(staged, exe); err != nil {
			_ = os.Rename(old, exe) // put the original back

			return fmt.Errorf("install %s: %w", filepath.Base(exe), err)
		}

		// The old binary is still mapped by this process; delete it next run.
		_ = os.Remove(old)

		return nil
	}

	if err := os.Rename(staged, exe); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(exe), err)
	}

	return nil
}

// CleanupStale removes leftover "<exe>.old" files from a previous Windows
// update. It is a no-op elsewhere and never fails the caller.
func CleanupStale(exe string) {
	if runtime.GOOS != "windows" {
		return
	}

	_ = os.Remove(exe + ".old")
}
