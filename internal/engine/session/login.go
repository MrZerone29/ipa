package session

import (
	"errors"
	"fmt"
	"strings"

	decstore "github.com/MrZerone29/ipa/engine/ipadecrypt/app/appstore"
	decconfig "github.com/MrZerone29/ipa/engine/ipadecrypt/app/config"
	toolappstore "github.com/MrZerone29/ipa/engine/ipatool/pkg/appstore"
)

// LoginInput is one App Store sign-in attempt from the web UI.
type LoginInput struct {
	Email    string
	Password string
	AuthCode string
}

// LoginResult reports a sign-in attempt.
type LoginResult struct {
	// AuthCodeRequired is set when Apple asked for a 2FA code. The caller
	// should retry with AuthCode filled in.
	AuthCodeRequired bool
	// Email and Name describe the signed-in account.
	Email string
	Name  string
	// Stage carries the human-readable progress of a slow sign-in.
	Stage string
}

// ErrLoginFailed wraps credential rejections so the UI can tell them apart
// from transport errors.
var ErrLoginFailed = errors.New("login failed")

// Account returns the signed-in account, or nil when no login is persisted.
func (s *Session) Account() *decstore.Account {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cfg.Apple.Email == "" {
		return nil
	}

	return s.cfg.Apple.Account()
}

// Login authenticates against the App Store and persists the account. It
// returns a result with AuthCodeRequired set when a 2FA code is needed.
func (s *Session) Login(in LoginInput, onStage func(string)) (LoginResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	email := strings.TrimSpace(in.Email)
	if email == "" {
		return LoginResult{}, fmt.Errorf("%w: Apple ID is required", ErrLoginFailed)
	}

	if in.Password == "" {
		return LoginResult{}, fmt.Errorf("%w: password is required", ErrLoginFailed)
	}

	stage := func(msg string) {
		s.stage = msg
		if onStage != nil {
			onStage(msg)
		}
	}

	acc, err := s.store.Login(email, in.Password, in.AuthCode, stage)
	if err != nil {
		if errors.Is(err, decstore.ErrAuthCodeRequired) {
			return LoginResult{AuthCodeRequired: true, Stage: s.stage}, nil
		}

		return LoginResult{Stage: s.stage}, err
	}

	s.cfg.Apple.SetAccount(acc)

	if err := s.cfg.Save(); err != nil {
		return LoginResult{}, fmt.Errorf("save account: %w", err)
	}

	return LoginResult{Email: acc.Email, Name: acc.Name, Stage: s.stage}, nil
}

// Reauth signs in again with the stored credentials, refreshing an expired
// password token.
func (s *Session) Reauth() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cfg.Apple.Email == "" {
		return ErrNotLoggedIn
	}

	acc, err := s.store.Login(s.cfg.Apple.Email, s.cfg.Apple.Password, "", nil)
	if err != nil {
		if errors.Is(err, decstore.ErrAuthCodeRequired) {
			return fmt.Errorf("%w: Apple wants a two-factor code; sign in again with a fresh one", ErrAuthCodeRequired)
		}

		return fmt.Errorf("re-auth: %w", err)
	}

	s.cfg.Apple.SetAccount(acc)

	if err := s.cfg.Save(); err != nil {
		return fmt.Errorf("save account: %w", err)
	}

	return nil
}

// Logout forgets the persisted account and revokes the App Store session.
func (s *Session) Logout() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	var revokeErr error

	if s.cfg.Apple.Email != "" {
		revokeErr = s.tool.Revoke()
	}

	s.cfg.Apple = decconfig.Apple{}

	if err := s.cfg.Save(); err != nil {
		return fmt.Errorf("save config: %w", err)
	}

	if revokeErr != nil {
		return fmt.Errorf("revoke credentials: %w", revokeErr)
	}

	return nil
}

// AccountFromTool returns the account persisted by the ipatool engine's
// keychain, if any.
func (s *Session) AccountFromTool() (*toolappstore.Account, error) {
	out, err := s.tool.AccountInfo()
	if err != nil {
		return nil, err
	}

	return &out.Account, nil
}
