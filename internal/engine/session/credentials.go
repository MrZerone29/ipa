package session

import (
	"errors"
	"fmt"
	"os"

	decfairplay "github.com/MrZerone29/ipa/engine/ipadecrypt/app/fairplay"
)

// CredentialKind selects an account's FairPlay credential.
type CredentialKind string

const (
	// CredentialStandard decodes regular App Store licenses.
	CredentialStandard CredentialKind = "standard"
	// CredentialArcade decodes Apple Arcade licenses.
	CredentialArcade CredentialKind = "arcade"
)

// CredentialStatus reports which FairPlay credentials are cached for the
// signed-in account.
type CredentialStatus struct {
	DSID     string `json:"dsid,omitempty"`
	Email    string `json:"email,omitempty"`
	Standard bool   `json:"standard"`
	Arcade   bool   `json:"arcade"`
}

// localCredentialID is the credential identity used when nobody is signed in,
// so a locally imported credential can decrypt IPAs offline.
const localCredentialID = "local"

// credentialID returns the identity credentials are stored under: the
// account's DSID when signed in, otherwise the offline identity.
func (s *Session) credentialID() string {
	if id := s.cfg.Apple.DirectoryServicesIdentifier; id != "" {
		return id
	}

	return localCredentialID
}

// credentialIDs lists the identities to try when loading a credential, the
// signed-in account first.
func (s *Session) credentialIDs() []string {
	if id := s.cfg.Apple.DirectoryServicesIdentifier; id != "" {
		return []string{id, localCredentialID}
	}

	return []string{localCredentialID}
}

// DSID returns the signed-in account's directory services identifier.
func (s *Session) DSID() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.cfg.Apple.DirectoryServicesIdentifier
}

// CredentialStatus reports whether credentials are cached for the account.
func (s *Session) CredentialStatus() CredentialStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := CredentialStatus{
		DSID:     s.cfg.Apple.DirectoryServicesIdentifier,
		Email:    s.cfg.Apple.Email,
		Standard: s.credentialCachedLocked(CredentialStandard),
		Arcade:   s.credentialCachedLocked(CredentialArcade),
	}

	return status
}

func (s *Session) credentialCachedLocked(kind CredentialKind) bool {
	for _, id := range s.credentialIDs() {
		path, err := s.paths.CredentialPath(id, kind == CredentialArcade)
		if err != nil {
			continue
		}

		if _, err := os.Stat(path); err == nil {
			return true
		}
	}

	return false
}

// SaveCredential stores a 16-byte FairPlay credential. When signed in it is
// stored for that account; otherwise it is stored under the offline identity
// so local IPAs can still be decrypted. Arcade credentials are optional.
func (s *Session) SaveCredential(kind CredentialKind, credential []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := decfairplay.ValidateCredential(credential); err != nil {
		return err
	}

	path, err := s.paths.CredentialPath(s.credentialID(), kind == CredentialArcade)
	if err != nil {
		return err
	}

	tmp := path + ".tmp"

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", tmp, err)
	}

	if _, err := f.Write(credential); err != nil {
		f.Close()
		os.Remove(tmp)

		return fmt.Errorf("write %s: %w", tmp, err)
	}

	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)

		return fmt.Errorf("sync %s: %w", tmp, err)
	}

	if err := f.Close(); err != nil {
		os.Remove(tmp)

		return fmt.Errorf("close %s: %w", tmp, err)
	}

	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)

		return fmt.Errorf("rename: %w", err)
	}

	return nil
}

// DeleteCredential removes a cached credential.
func (s *Session) DeleteCredential(kind CredentialKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var firstErr error

	for _, id := range s.credentialIDs() {
		path, err := s.paths.CredentialPath(id, kind == CredentialArcade)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}

	return firstErr
}

// Credentials loads the cached FairPlay credentials: the signed-in account's
// first, then any credential imported while signed out. It fails when no
// standard credential is cached, because decryption cannot run without one.
func (s *Session) Credentials() (decfairplay.Credentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	load := func(arcade bool) ([]byte, error) {
		var lastErr error

		for _, id := range s.credentialIDs() {
			path, err := s.paths.CredentialPath(id, arcade)
			if err != nil {
				lastErr = err

				continue
			}

			cred, err := decfairplay.LoadCredential(path)
			if err == nil {
				return cred, nil
			}

			lastErr = err
		}

		if lastErr == nil {
			lastErr = errors.New("no credential")
		}

		return nil, lastErr
	}

	standard, err := load(false)
	if err != nil {
		return decfairplay.Credentials{}, fmt.Errorf("no FairPlay credential cached for this account (import one in Settings): %w", err)
	}

	creds := decfairplay.Credentials{Standard: standard}

	if arcade, err := load(true); err == nil {
		creds.Arcade = arcade
	}

	return creds, nil
}
