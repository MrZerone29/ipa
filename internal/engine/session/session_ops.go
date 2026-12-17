package session

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	decstore "github.com/MrZerone29/ipa/engine/ipadecrypt/app/appstore"
	decpipeline "github.com/MrZerone29/ipa/engine/ipadecrypt/app/pipeline"
	toolappstore "github.com/MrZerone29/ipa/engine/ipatool/pkg/appstore"
)

// ErrNotLoggedIn is returned when an App Store operation needs an account but
// none is persisted.
var ErrNotLoggedIn = errors.New("not signed in to the App Store")

// ErrPasswordTokenExpired is returned when Apple rejected the stored session
// token. The caller should sign in again.
var ErrPasswordTokenExpired = decstore.ErrPasswordTokenExpired

// ErrLicenseRequired is returned when the account does not own the app yet.
// The caller should acquire a license (Purchase) and retry.
var ErrLicenseRequired = decstore.ErrLicenseRequired

// ErrAuthCodeRequired is returned when Apple wants a fresh two-factor code,
// typically after the stored session expired mid-operation.
var ErrAuthCodeRequired = errors.New("two-factor code required")

// AppInfo is one App Store catalog entry, normalized across both engines.
type AppInfo struct {
	ID           int64     `json:"id"`
	BundleID     string    `json:"bundleId"`
	Name         string    `json:"name"`
	Version      string    `json:"version,omitempty"`
	Price        float64   `json:"price,omitempty"`
	PurchaseDate time.Time `json:"purchaseDate,omitzero"`
	Platforms    []string  `json:"platforms,omitempty"`
}

// VersionInfo is one downloadable version of an app.
type VersionInfo struct {
	ExternalID     string    `json:"externalId"`
	DisplayVersion string    `json:"displayVersion,omitempty"`
	ReleaseDate    time.Time `json:"releaseDate,omitzero"`
}

// ListVersionsResult is the full version history of an app.
type ListVersionsResult struct {
	BundleID   string        `json:"bundleId"`
	Name       string        `json:"name"`
	Current    string        `json:"current,omitempty"`
	Latest     string        `json:"latest,omitempty"`
	Versions   []VersionInfo `json:"versions"`
	VersionIDs []string      `json:"versionIds"`

	// Partial reports that only the newest versions carry metadata; fetch the
	// rest through the per-version endpoint.
	Partial bool `json:"partial,omitempty"`
}

// DownloadTicket is a prepared App Store download. It hides the engine's
// ticket type from the rest of the program.
type DownloadTicket struct {
	BundleID string `json:"bundleId"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Size     int64  `json:"size"`

	ticket     decstore.DownloadTicket
	accountOff *decstore.Account
}

// requireAccountLocked returns the signed-in account. Callers hold s.mu.
func (s *Session) requireAccountLocked() (*decstore.Account, error) {
	if s.cfg.Apple.Email == "" {
		return nil, ErrNotLoggedIn
	}

	return s.cfg.Apple.Account(), nil
}

// Lookup resolves an app by bundle ID or numeric App Store ID.
func (s *Session) Lookup(bundleID, appID string) (decstore.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return decstore.App{}, err
	}

	return s.lookupLocked(acc, bundleID, appID)
}

func (s *Session) lookupLocked(acc *decstore.Account, bundleID, appID string) (decstore.App, error) {
	if appID != "" {
		return s.store.LookupByAppID(acc, appID)
	}

	return s.store.LookupByBundleID(acc, bundleID)
}

// Search queries the App Store catalog through the ipatool engine.
func (s *Session) Search(term string, limit int64) ([]AppInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return nil, err
	}

	if limit <= 0 {
		limit = 25
	}

	out, err := s.tool.Search(toolappstore.SearchInput{
		Account:  toolAccount(acc),
		Term:     term,
		Limit:    limit,
		Platform: toolappstore.PlatformIPhone,
	})
	if err != nil {
		return nil, err
	}

	apps := make([]AppInfo, 0, len(out.Results))
	for _, a := range out.Results {
		apps = append(apps, toolAppInfo(a))
	}

	return apps, nil
}

// FindApps resolves a search box entry that may be an App Store URL, an
// "id123" or numeric ID, a bundle ID, or a plain search term. ID lookups hit
// the catalog directly; everything else goes through Search, with exact
// bundle ID matches moved to the front.
func (s *Session) FindApps(input string, limit int64) ([]AppInfo, error) {
	ref := ParseAppRef(input)

	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return nil, err
	}

	if !ref.IsEmpty() {
		app, err := s.lookupLocked(acc, ref.BundleID, ref.AppID)
		if err == nil && (app.Name != "" || app.BundleID != "") {
			return []AppInfo{{ID: app.ID, BundleID: app.BundleID, Name: app.Name, Version: app.Version, Price: app.Price}}, nil
		}

		// Only a hard miss falls through to a text search; auth or network
		// errors are reported as they are.
		if err != nil && !errors.Is(err, decstore.ErrAppNotFound) {
			return nil, err
		}
	}

	if limit <= 0 {
		limit = 25
	}

	out, err := s.tool.Search(toolappstore.SearchInput{
		Account:  toolAccount(acc),
		Term:     input,
		Limit:    limit,
		Platform: toolappstore.PlatformIPhone,
	})
	if err != nil {
		return nil, err
	}

	apps := make([]AppInfo, 0, len(out.Results))
	for _, a := range out.Results {
		apps = append(apps, toolAppInfo(a))
	}

	if ref.BundleID != "" {
		slices.SortStableFunc(apps, func(a, b AppInfo) int {
			return rank(b.BundleID == ref.BundleID) - rank(a.BundleID == ref.BundleID)
		})
	}

	return apps, nil
}

func rank(v bool) int {
	if v {
		return 1
	}

	return 0
}

// Owned lists the first page of apps the account already owns.
func (s *Session) Owned() ([]AppInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return nil, err
	}

	out, err := s.tool.OwnedApps(toolappstore.OwnedAppsInput{
		Account:  toolAccount(acc),
		Page:     1,
		Limit:    100,
		Platform: toolappstore.PlatformIPhone,
	})
	if err != nil {
		return nil, err
	}

	apps := make([]AppInfo, 0, len(out.Results))
	for _, a := range out.Results {
		apps = append(apps, toolAppInfo(a))
	}

	return apps, nil
}

// ListVersions returns every downloadable version of an app, newest first.
func (s *Session) ListVersions(bundleID, appID string) (ListVersionsResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return ListVersionsResult{}, err
	}

	app, err := s.lookupLocked(acc, bundleID, appID)
	if err != nil {
		return ListVersionsResult{}, err
	}

	s.loadVersionCache(app.BundleID)

	out, err := s.store.ListVersions(acc, app)
	if err != nil {
		return ListVersionsResult{}, err
	}

	res := ListVersionsResult{
		BundleID: app.BundleID,
		Name:     app.Name,
		Current:  app.Version,
		Latest:   out.LatestExternalVersionID,
	}

	// Apple returns the IDs oldest -> newest and can repeat one; the UI wants
	// each version once, newest first.
	seen := make(map[string]bool, len(out.ExternalVersionIDs))
	res.VersionIDs = make([]string, 0, len(out.ExternalVersionIDs))

	for i := len(out.ExternalVersionIDs) - 1; i >= 0; i-- {
		id := out.ExternalVersionIDs[i]
		if seen[id] {
			continue
		}

		seen[id] = true
		res.VersionIDs = append(res.VersionIDs, id)
	}

	// Each metadata lookup costs two attested Store round trips, so only the
	// newest versions are resolved eagerly; the rest load on demand through
	// VersionMetadata, which caches to disk. Hammering Apple with one request
	// per historical version risks rate limits or an account flag.
	const eagerMetadata = 3

	n := min(eagerMetadata, len(res.VersionIDs))
	res.Versions = make([]VersionInfo, n)
	res.Partial = n < len(res.VersionIDs)

	var wg sync.WaitGroup

	for i := range n {
		wg.Add(1)

		go func() {
			defer wg.Done()
			res.Versions[i] = s.versionInfoLocked(acc, app, res.VersionIDs[i])
		}()
	}

	wg.Wait()

	return res, nil
}

// VersionMetadata resolves one version's display version and release date,
// reusing the on-disk cache when possible.
func (s *Session) VersionMetadata(bundleID, appID, externalID string) (VersionInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return VersionInfo{}, err
	}

	app, err := s.lookupLocked(acc, bundleID, appID)
	if err != nil {
		return VersionInfo{}, err
	}

	info := s.versionInfoLocked(acc, app, externalID)
	if info.DisplayVersion == "" && info.ReleaseDate.IsZero() {
		return info, errors.New("version metadata unavailable")
	}

	return info, nil
}

// versionInfoLocked reads one version's metadata from the disk cache or asks
// the Store. Callers hold s.mu; the cache map itself is guarded by cacheMu.
func (s *Session) versionInfoLocked(acc *decstore.Account, app decstore.App, externalID string) VersionInfo {
	if cached, ok := s.cachedVersion(app.BundleID, externalID); ok {
		return cached
	}

	meta, err := s.store.GetVersionMetadata(acc, app, externalID)
	if err != nil {
		return VersionInfo{ExternalID: externalID}
	}

	info := VersionInfo{
		ExternalID:     externalID,
		DisplayVersion: meta.DisplayVersion,
		ReleaseDate:    meta.ReleaseDate,
	}
	s.storeVersion(app.BundleID, info)

	return info
}

func (s *Session) cachedVersion(bundleID, externalID string) (VersionInfo, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	info, ok := s.versionCache[bundleID][externalID]

	return info, ok
}

// storeVersion caches one lookup in memory and on disk so later runs (and
// the per-version endpoint) do not hit Apple again.
func (s *Session) storeVersion(bundleID string, info VersionInfo) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	if s.versionCache == nil {
		s.versionCache = make(map[string]map[string]VersionInfo)
	}

	if s.versionCache[bundleID] == nil {
		s.versionCache[bundleID] = make(map[string]VersionInfo)
	}

	if _, exists := s.versionCache[bundleID][info.ExternalID]; exists {
		return
	}

	s.versionCache[bundleID][info.ExternalID] = info

	path, err := s.paths.VersionsCacheFile(bundleID)
	if err != nil {
		return
	}

	data, err := json.MarshalIndent(s.versionCache[bundleID], "", "  ")
	if err != nil {
		return
	}

	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, data, 0o644)
}

// loadVersionCache warms the in-memory cache from disk. Failures are not
// fatal: an unreadable cache just means slower lookups.
func (s *Session) loadVersionCache(bundleID string) {
	path, err := s.paths.VersionsCacheFile(bundleID)
	if err != nil {
		return
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	var entries map[string]VersionInfo
	if json.Unmarshal(data, &entries) != nil {
		return
	}

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()

	if s.versionCache == nil {
		s.versionCache = make(map[string]map[string]VersionInfo)
	}

	if s.versionCache[bundleID] == nil {
		s.versionCache[bundleID] = make(map[string]VersionInfo)
	}

	for id, info := range entries {
		if _, exists := s.versionCache[bundleID][id]; !exists {
			s.versionCache[bundleID][id] = info
		}
	}
}

// Purchase acquires a (free) license for the app. An existing license is not
// an error.
func (s *Session) Purchase(bundleID, appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return err
	}

	app, err := s.lookupLocked(acc, bundleID, appID)
	if err != nil {
		return err
	}

	err = s.store.Purchase(acc, app)
	if err != nil && !errors.Is(err, decstore.ErrLicenseAlreadyExists) {
		return err
	}

	return nil
}

// PrepareDownload requests a download ticket, optionally for a specific
// external version ID.
func (s *Session) PrepareDownload(bundleID, appID, versionID string) (DownloadTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, err := s.requireAccountLocked()
	if err != nil {
		return DownloadTicket{}, err
	}

	app, err := s.lookupLocked(acc, bundleID, appID)
	if err != nil {
		return DownloadTicket{}, err
	}

	ticket, err := s.store.PrepareDownload(acc, app, versionID)
	if err != nil {
		return DownloadTicket{}, err
	}

	return DownloadTicket{
		BundleID:   app.BundleID,
		Name:       app.Name,
		Version:    ticket.Version(),
		Size:       ticket.FileSize(),
		ticket:     ticket,
		accountOff: acc,
	}, nil
}

// CompleteDownload streams a prepared ticket's IPA to outPath.
func (s *Session) CompleteDownload(ticket DownloadTicket, outPath string, onProgress func(cur, total int64)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ticket.accountOff == nil {
		return ErrNotLoggedIn
	}

	_, err := s.store.CompleteDownload(ticket.accountOff, ticket.ticket, outPath, onProgress)

	return err
}

// VerifyIPA checks a locally produced IPA for leftover encryption. sourceIPA
// may be empty.
func (s *Session) VerifyIPA(outputIPA, sourceIPA string) (decpipeline.VerifyResult, error) {
	return decpipeline.Verify(outputIPA, sourceIPA, false)
}

// AppInfoFromStore normalizes a decrypt-engine catalog entry.
func AppInfoFromStore(a decstore.App) AppInfo {
	return AppInfo{
		ID:       a.ID,
		BundleID: a.BundleID,
		Name:     a.Name,
		Version:  a.Version,
		Price:    a.Price,
	}
}

func toolAppInfo(a toolappstore.App) AppInfo {
	platforms := make([]string, 0, len(a.Platforms))
	for _, p := range a.Platforms {
		platforms = append(platforms, string(p))
	}

	return AppInfo{
		ID:           a.ID,
		BundleID:     a.BundleID,
		Name:         a.Name,
		Version:      a.Version,
		Price:        a.Price,
		PurchaseDate: a.PurchaseDate,
		Platforms:    platforms,
	}
}

// toolAccount converts the shared account into the ipatool engine's shape.
func toolAccount(acc *decstore.Account) toolappstore.Account {
	return toolappstore.Account{
		Email:               acc.Email,
		PasswordToken:       acc.PasswordToken,
		DirectoryServicesID: acc.DirectoryServicesID,
		Name:                acc.Name,
		StoreFront:          acc.StoreFront,
		Password:            acc.Password,
		Pod:                 acc.Pod,
	}
}
