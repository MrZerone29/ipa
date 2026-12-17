// Package decrypt orchestrates App Store downloads and offline FairPlay
// decryption on top of the shared session.
package decrypt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	decfairplay "github.com/MrZerone29/ipa/engine/ipadecrypt/app/fairplay"
	decpipeline "github.com/MrZerone29/ipa/engine/ipadecrypt/app/pipeline"

	"github.com/MrZerone29/ipa/internal/engine/session"
	"github.com/MrZerone29/ipa/internal/portable"
)

// ErrRetryExhausted reports that an operation kept hitting recoverable
// failures (expired token, missing license) after retrying.
var ErrRetryExhausted = errors.New("giving up after repeated retries")

// Progress receives human-readable stages and byte progress. Either callback
// may be nil.
type Progress struct {
	Stage func(string)
	Bytes func(cur, total int64)
	// Detail records a verbose, per-step message (one per extracted entry or
	// decrypted binary). May be nil.
	Detail func(format string, args ...any)
}

func (p Progress) detail(format string, args ...any) {
	if p.Detail != nil {
		p.Detail(format, args...)
	}
}

func (p Progress) stage(msg string) {
	if p.Stage != nil {
		p.Stage(msg)
	}
}

func (p Progress) bytes(cur, total int64) {
	if p.Bytes != nil {
		p.Bytes(cur, total)
	}
}

// Service runs downloads and decryptions against the shared session.
type Service struct {
	sess   *session.Session
	layout portable.Layout
}

// New creates the service.
func New(sess *session.Session, layout portable.Layout) *Service {
	return &Service{sess: sess, layout: layout}
}

// DownloadRequest selects what to download.
type DownloadRequest struct {
	BundleID  string `json:"bundleId,omitempty"`
	AppID     string `json:"appId,omitempty"`
	VersionID string `json:"versionId,omitempty"`
}

// DownloadResult describes a downloaded encrypted IPA.
type DownloadResult struct {
	Path     string `json:"path"`
	BundleID string `json:"bundleId"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Size     int64  `json:"size"`
}

// DecryptOptions tune the decryption.
type DecryptOptions struct {
	SkipAppex bool `json:"skipAppex"`
	KeepWatch bool `json:"keepWatch"`
	AllSlices bool `json:"allSlices"`
}

// VerifySummary is the serializable form of a pipeline verification.
type VerifySummary struct {
	OK             bool     `json:"ok"`
	Scanned        int      `json:"scanned"`
	Compared       int      `json:"compared"`
	StillEncrypted []string `json:"stillEncrypted,omitempty"`
	AllZeroCrypt   []string `json:"allZeroCrypt,omitempty"`
	Mismatches     []string `json:"mismatches,omitempty"`
	Missing        []string `json:"missing,omitempty"`
	Skipped        []string `json:"skipped,omitempty"`
}

// DecryptResult describes a decrypted IPA.
type DecryptResult struct {
	SourcePath string        `json:"sourcePath"`
	OutputPath string        `json:"outputPath"`
	BundleID   string        `json:"bundleId"`
	Version    string        `json:"version"`
	Binaries   int           `json:"binaries"`
	Pages      int           `json:"pages"`
	Verify     VerifySummary `json:"verify"`
}

// Download fetches the encrypted IPA for an app into the downloads directory.
// It transparently acquires a missing license and re-authenticates an expired
// session, then returns the path of the encrypted IPA.
func (s *Service) Download(ctx context.Context, req DownloadRequest, p Progress) (DownloadResult, error) {
	if err := ctx.Err(); err != nil {
		return DownloadResult{}, err
	}

	if req.BundleID == "" && req.AppID == "" {
		return DownloadResult{}, errors.New("bundleId or appId is required")
	}

	p.stage("resolving download ticket")

	ticket, err := s.prepareTicket(req, p)
	if err != nil {
		return DownloadResult{}, err
	}

	if err := ctx.Err(); err != nil {
		return DownloadResult{}, err
	}

	name := SafeFileName(ticket.BundleID + "_" + ticket.Version + ".ipa")
	path := filepath.Join(s.layout.Downloads, name)

	p.detail("ticket: %s %s (%s), %d bytes", ticket.Name, ticket.Version, ticket.BundleID, ticket.Size)
	p.detail("saving to %s", path)

	p.stage("downloading " + ticket.Name + " " + ticket.Version)
	p.bytes(0, ticket.Size)

	if err := s.sess.CompleteDownload(ticket, path, func(cur, total int64) {
		p.bytes(cur, total)
	}); err != nil {
		return DownloadResult{}, err
	}

	info, err := os.Stat(path)
	if err != nil {
		return DownloadResult{}, fmt.Errorf("downloaded IPA: %w", err)
	}

	p.detail("downloaded %d bytes", info.Size())

	return DownloadResult{
		Path:     path,
		BundleID: ticket.BundleID,
		Name:     ticket.Name,
		Version:  ticket.Version,
		Size:     info.Size(),
	}, nil
}

// prepareTicket requests a ticket, recovering a missing license or an
// expired session up to three times.
func (s *Service) prepareTicket(req DownloadRequest, p Progress) (session.DownloadTicket, error) {
	var lastErr error

	for range 3 {
		ticket, err := s.sess.PrepareDownload(req.BundleID, req.AppID, req.VersionID)
		switch {
		case err == nil:
			return ticket, nil
		case errors.Is(err, session.ErrLicenseRequired):
			p.stage("acquiring license")
			p.detail("license required for %s; acquiring it now", appLabel(req.BundleID, req.AppID))

			if perr := s.sess.Purchase(req.BundleID, req.AppID); perr != nil {
				return session.DownloadTicket{}, perr
			}

			p.detail("license acquired")

			lastErr = err
		case errors.Is(err, session.ErrPasswordTokenExpired):
			p.stage("session expired, signing in again")

			if rerr := s.sess.Reauth(); rerr != nil {
				return session.DownloadTicket{}, rerr
			}

			lastErr = err
		default:
			return session.DownloadTicket{}, err
		}
	}

	return session.DownloadTicket{}, fmt.Errorf("%w: %v", ErrRetryExhausted, lastErr)
}

// Decrypt decrypts a local (encrypted) IPA into the decrypted directory and
// verifies the result against its source.
func (s *Service) Decrypt(ctx context.Context, src string, opts DecryptOptions, p Progress) (DecryptResult, error) {
	if err := ctx.Err(); err != nil {
		return DecryptResult{}, err
	}

	if !s.layout.Inside(src) {
		return DecryptResult{}, errors.New("source IPA is outside the data directory")
	}

	if _, err := os.Stat(src); err != nil {
		return DecryptResult{}, fmt.Errorf("source IPA: %w", err)
	}

	bundleID, version, err := decpipeline.AppInfo(src)
	if err != nil {
		// Not fatal: a package without a readable Info.plist still decrypts.
		bundleID, version = "", ""
	}

	creds, err := s.sess.Credentials()
	if err != nil {
		return DecryptResult{}, err
	}

	base := SafeFileName(strings.TrimSuffix(filepath.Base(src), filepath.Ext(src)))
	if bundleID != "" && version != "" {
		base = SafeFileName(bundleID + "_" + version)
	}

	outPath := filepath.Join(s.layout.Decrypted, base+".decrypted.ipa")

	p.detail("source: %s", src)
	p.detail("target: %s", outPath)
	if bundleID != "" {
		p.detail("app: %s %s", bundleID, version)
	}

	p.stage("decrypting")

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return DecryptResult{}, fmt.Errorf("create output: %w", err)
	}

	summary, decryptErr := decfairplay.DecryptWithDetail(src, f, creds, opts.SkipAppex, opts.KeepWatch, opts.AllSlices, p.detail)

	closeErr := f.Close()

	if decryptErr != nil {
		os.Remove(outPath)

		return DecryptResult{}, decryptErr
	}

	if closeErr != nil {
		os.Remove(outPath)

		return DecryptResult{}, fmt.Errorf("write output: %w", closeErr)
	}

	if err := ctx.Err(); err != nil {
		return DecryptResult{}, err
	}

	p.stage("verifying")

	verify, err := s.sess.VerifyIPA(outPath, src)
	if err != nil {
		return DecryptResult{}, fmt.Errorf("verify: %w", err)
	}

	res := DecryptResult{
		SourcePath: src,
		OutputPath: outPath,
		BundleID:   bundleID,
		Version:    version,
		Binaries:   summary.Binaries,
		Pages:      summary.Pages,
		Verify:     summarizeVerify(verify),
	}

	if !verify.OK() {
		return res, fmt.Errorf("verification failed for %s", filepath.Base(outPath))
	}

	return res, nil
}

// DownloadAndDecrypt downloads an app and decrypts the result in one call.
type CombinedResult struct {
	Download DownloadResult `json:"download"`
	Decrypt  DecryptResult  `json:"decrypt"`
}

// DownloadAndDecrypt is the one-click flow used by the web UI.
func (s *Service) DownloadAndDecrypt(ctx context.Context, req DownloadRequest, opts DecryptOptions, p Progress) (CombinedResult, error) {
	dl, err := s.Download(ctx, req, p)
	if err != nil {
		return CombinedResult{}, err
	}

	dec, err := s.Decrypt(ctx, dl.Path, opts, p)
	if err != nil {
		return CombinedResult{Download: dl}, err
	}

	return CombinedResult{Download: dl, Decrypt: dec}, nil
}

func summarizeVerify(v decpipeline.VerifyResult) VerifySummary {
	out := VerifySummary{
		OK:             v.OK(),
		Scanned:        v.Scanned,
		Compared:       v.Compared,
		StillEncrypted: v.StillEncrypted,
		AllZeroCrypt:   v.AllZeroCrypt,
		Missing:        v.Missing,
		Skipped:        v.Skipped,
	}

	for _, m := range v.Mismatches {
		out.Mismatches = append(out.Mismatches, m.Name+": "+m.Reason)
	}

	return out
}

// SafeFileName reduces name to a portable file name that cannot escape its
// directory.
func SafeFileName(name string) string {
	var b strings.Builder

	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}

	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "file"
	}

	return out
}

// appLabel names an app for log lines, preferring the bundle ID.
func appLabel(bundleID, appID string) string {
	if bundleID != "" {
		return bundleID
	}

	if appID != "" {
		return "app " + appID
	}

	return "app"
}
