package session

import (
	"errors"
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

	// Apple returns the IDs oldest -> newest; the UI wants newest first.
	ids := out.ExternalVersionIDs
	res.VersionIDs = make([]string, 0, len(ids))

	for i := len(ids) - 1; i >= 0; i-- {
		res.VersionIDs = append(res.VersionIDs, ids[i])
	}

	for _, id := range res.VersionIDs {
		meta, err := s.store.GetVersionMetadata(acc, app, id)
		if err != nil {
			res.Versions = append(res.Versions, VersionInfo{ExternalID: id})
			continue
		}

		res.Versions = append(res.Versions, VersionInfo{
			ExternalID:     id,
			DisplayVersion: meta.DisplayVersion,
			ReleaseDate:    meta.ReleaseDate,
		})
	}

	return res, nil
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
