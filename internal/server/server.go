// Package server exposes the tool over HTTP: a JSON API backed by the shared
// session, jobs manager and decrypt service, plus the embedded web UI.
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/MrZerone29/ipa/internal/engine/decrypt"
	"github.com/MrZerone29/ipa/internal/engine/jobs"
	"github.com/MrZerone29/ipa/internal/engine/session"
	"github.com/MrZerone29/ipa/internal/portable"
	"github.com/MrZerone29/ipa/internal/update"
)

// Options configures a server.
type Options struct {
	Layout  portable.Layout
	Session *session.Session
	Service *decrypt.Service
	Jobs    *jobs.Manager
	// WebFS serves the UI at /. Nil disables the UI (API only).
	WebFS http.FileSystem
	// Token, when set, is required in the X-IPA-Token header or as ?token=
	// for every API call. The CLI sets it when binding beyond localhost.
	Token string
	// Updater checks for and installs newer releases. Nil builds a default
	// one for this version.
	Updater *update.Updater
	// Logger defaults to log.Default().
	Logger *log.Logger
}

// Server is the HTTP handler set.
type Server struct {
	opts Options
	log  *log.Logger
	mux  *http.ServeMux
}

// New builds the server and its routes.
func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}

	if opts.Updater == nil {
		opts.Updater = &update.Updater{Current: Version}
	}

	s := &Server{opts: opts, log: opts.Logger, mux: http.NewServeMux()}
	s.routes()

	return s
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler {
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	m := s.mux

	// Auth and account.
	m.HandleFunc("GET /api/status", s.handleStatus)
	m.HandleFunc("GET /api/update", s.handleUpdateCheck)
	m.HandleFunc("POST /api/update", s.handleUpdateApply)
	m.HandleFunc("POST /api/login", s.handleLogin)
	m.HandleFunc("POST /api/logout", s.handleLogout)

	// Catalog.
	m.HandleFunc("GET /api/search", s.handleSearch)
	m.HandleFunc("GET /api/owned", s.handleOwned)
	m.HandleFunc("GET /api/apps/{appRef}/versions", s.handleVersions)
	m.HandleFunc("GET /api/apps/{appRef}/versions/{externalId}", s.handleVersionMetadata)

	// Store operations.
	m.HandleFunc("POST /api/purchase", s.handlePurchase)

	// Downloads.
	m.HandleFunc("POST /api/downloads", s.handleDownload)
	m.HandleFunc("POST /api/download-and-decrypt", s.handleDownloadAndDecrypt)

	// Decryption.
	m.HandleFunc("POST /api/decrypt", s.handleDecrypt)
	m.HandleFunc("POST /api/verify", s.handleVerify)

	// Uploads (encrypted or already decrypted IPA sent from a phone).
	m.HandleFunc("POST /api/uploads", s.handleUpload)

	// Credentials.
	m.HandleFunc("GET /api/credentials", s.handleCredentialStatus)
	m.HandleFunc("PUT /api/credentials/{kind}", s.handleCredentialSave)
	m.HandleFunc("DELETE /api/credentials/{kind}", s.handleCredentialDelete)

	// Jobs.
	m.HandleFunc("GET /api/jobs", s.handleJobs)
	m.HandleFunc("GET /api/jobs/{id}", s.handleJob)
	m.HandleFunc("GET /api/jobs/{id}/log", s.handleJobLog)
	m.HandleFunc("POST /api/jobs/{id}/cancel", s.handleJobCancel)

	// Files in the data directory (downloads, decrypted, uploads).
	m.HandleFunc("GET /api/files", s.handleFiles)
	m.HandleFunc("GET /api/files/{path...}", s.handleFileGet)
	m.HandleFunc("DELETE /api/files/{path...}", s.handleFileDelete)

	// Web UI.
	if s.opts.WebFS != nil {
		m.Handle("GET /", s.webHandler())
	}
}

// ---- helpers --------------------------------------------------------------

func (s *Server) authorized(r *http.Request) bool {
	if s.opts.Token == "" {
		return true
	}

	if r.Header.Get("X-IPA-Token") == s.opts.Token {
		return true
	}

	return r.URL.Query().Get("token") == s.opts.Token
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)

	_ = enc.Encode(v)
}

// apiError is the JSON error envelope.
type apiError struct {
	Error string `json:"error"`
	// Code lets the UI react, e.g. "auth_code_required".
	Code string `json:"code,omitempty"`
}

func writeError(w http.ResponseWriter, status int, code string, err error) {
	msg := "internal error"
	if err != nil {
		msg = err.Error()
	}

	writeJSON(w, status, apiError{Error: msg, Code: code})
}

// decodeJSON reads a JSON body with a size limit.
func decodeJSON(r *http.Request, v any, limit int64) error {
	if limit <= 0 {
		limit = 1 << 20
	}

	ct := r.Header.Get("Content-Type")
	if ct != "" {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && mt != "application/json" {
			return fmt.Errorf("expected application/json, got %s", mt)
		}
	}

	dec := json.NewDecoder(io.LimitReader(r.Body, limit))
	dec.DisallowUnknownFields()

	return dec.Decode(v)
}

// statusFor maps engine errors to HTTP status codes.
func statusFor(err error) (int, string) {
	switch {
	case err == nil:
		return http.StatusOK, ""
	case errors.Is(err, session.ErrNotLoggedIn):
		return http.StatusUnauthorized, "not_logged_in"
	case errors.Is(err, session.ErrPasswordTokenExpired):
		return http.StatusUnauthorized, "token_expired"
	case errors.Is(err, session.ErrAuthCodeRequired):
		return http.StatusUnauthorized, "auth_code_required"
	case errors.Is(err, session.ErrLicenseRequired):
		return http.StatusConflict, "license_required"
	case errors.Is(err, os.ErrNotExist):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, context.Canceled), errors.Is(err, jobs.ErrCanceled):
		return http.StatusConflict, "canceled"
	default:
		return http.StatusBadGateway, "engine_error"
	}
}

func (s *Server) writeEngineError(w http.ResponseWriter, err error) {
	status, code := statusFor(err)
	writeError(w, status, code, err)
}

// ---- auth -----------------------------------------------------------------

type statusResponse struct {
	Version    string                   `json:"version"`
	DataDir    string                   `json:"dataDir"`
	Account    *accountInfo             `json:"account,omitempty"`
	Credential session.CredentialStatus `json:"credential"`
	Jobs       int                      `json:"jobs"`
}

type accountInfo struct {
	Email   string `json:"email"`
	Name    string `json:"name,omitempty"`
	DSID    string `json:"dsid,omitempty"`
	Country string `json:"country,omitempty"`
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	resp := statusResponse{
		Version:    Version,
		DataDir:    s.opts.Layout.Root,
		Credential: s.opts.Session.CredentialStatus(),
	}

	if acc := s.opts.Session.Account(); acc != nil {
		resp.Account = &accountInfo{Email: acc.Email, Name: acc.Name, DSID: acc.DirectoryServicesID, Country: acc.StoreFront}
	}

	if s.opts.Jobs != nil {
		resp.Jobs = len(s.opts.Jobs.List())
	}

	writeJSON(w, http.StatusOK, resp)
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	AuthCode string `json:"authCode"`
}

type loginResponse struct {
	OK               bool   `json:"ok"`
	AuthCodeRequired bool   `json:"authCodeRequired"`
	Email            string `json:"email,omitempty"`
	Name             string `json:"name,omitempty"`
	Stage            string `json:"stage,omitempty"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	var req loginRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	res, err := s.opts.Session.Login(session.LoginInput{Email: req.Email, Password: req.Password, AuthCode: req.AuthCode}, nil)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "login_failed", err)
		return
	}

	writeJSON(w, http.StatusOK, loginResponse{
		OK:               !res.AuthCodeRequired,
		AuthCodeRequired: res.AuthCodeRequired,
		Email:            res.Email,
		Name:             res.Name,
		Stage:            res.Stage,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	if err := s.opts.Session.Logout(); err != nil {
		s.log.Printf("logout: %v", err)
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- catalog --------------------------------------------------------------

type appJSON struct {
	ID        int64    `json:"id"`
	BundleID  string   `json:"bundleId"`
	Name      string   `json:"name"`
	Version   string   `json:"version,omitempty"`
	Price     float64  `json:"price,omitempty"`
	Platforms []string `json:"platforms,omitempty"`
}

func appToJSON(a session.AppInfo) appJSON {
	return appJSON{ID: a.ID, BundleID: a.BundleID, Name: a.Name, Version: a.Version, Price: a.Price, Platforms: a.Platforms}
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	term := strings.TrimSpace(r.URL.Query().Get("q"))
	if term == "" {
		writeError(w, http.StatusBadRequest, "bad_request", errors.New("q is required"))
		return
	}

	limit, _ := strconv.ParseInt(r.URL.Query().Get("limit"), 10, 64)

	apps, err := s.opts.Session.FindApps(term, limit)
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	out := make([]appJSON, 0, len(apps))
	for _, a := range apps {
		out = append(out, appToJSON(a))
	}

	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (s *Server) handleOwned(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	apps, err := s.opts.Session.Owned()
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	out := make([]appJSON, 0, len(apps))
	for _, a := range apps {
		out = append(out, appToJSON(a))
	}

	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

// splitAppRef turns a path reference into (bundleID, appID): a numeric value
// is an App Store ID, anything else a bundle ID.
func splitAppRef(ref string) (bundleID, appID string) {
	if _, err := strconv.ParseInt(ref, 10, 64); err == nil {
		return "", ref
	}

	return ref, ""
}

func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	bundleID, appID := splitAppRef(r.PathValue("appRef"))

	res, err := s.opts.Session.ListVersions(bundleID, appID)
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleVersionMetadata(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	bundleID, appID := splitAppRef(r.PathValue("appRef"))

	info, err := s.opts.Session.VersionMetadata(bundleID, appID, r.PathValue("externalId"))
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, info)
}

// ---- store operations -----------------------------------------------------

type purchaseRequest struct {
	BundleID string `json:"bundleId"`
	AppID    string `json:"appId"`
}

func (s *Server) handlePurchase(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	var req purchaseRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	if req.BundleID == "" && req.AppID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", errors.New("bundleId or appId is required"))
		return
	}

	if err := s.opts.Session.Purchase(req.BundleID, req.AppID); err != nil {
		s.writeEngineError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- jobs-backed work -----------------------------------------------------

// startJob registers a job and returns its initial snapshot.
func (s *Server) startJob(w http.ResponseWriter, kind jobs.Kind, title string, fn jobs.Fn) bool {
	if s.opts.Jobs == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", errors.New("job manager unavailable"))
		return false
	}

	snap, err := s.opts.Jobs.Start(kind, title, fn)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_start", err)
		return false
	}

	writeJSON(w, http.StatusAccepted, snap)

	return true
}

type downloadRequest struct {
	BundleID  string `json:"bundleId"`
	AppID     string `json:"appId"`
	VersionID string `json:"versionId"`
	Decrypt   bool   `json:"decrypt"`
	SkipAppex bool   `json:"skipAppex"`
	KeepWatch bool   `json:"keepWatch"`
	AllSlices bool   `json:"allSlices"`
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	var req downloadRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	if req.BundleID == "" && req.AppID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", errors.New("bundleId or appId is required"))
		return
	}

	title := "Download " + firstNonEmpty(req.BundleID, req.AppID)

	s.startJob(w, jobs.KindDownload, title, func(ctx context.Context, run *jobs.Run) (string, error) {
		defer run.Close()

		res, err := s.opts.Service.Download(ctx, decrypt.DownloadRequest{
			BundleID:  req.BundleID,
			AppID:     req.AppID,
			VersionID: req.VersionID,
		}, progressFor(run))
		if err != nil {
			return "", err
		}

		run.Logf("downloaded %s %s -> %s (%d bytes)", res.BundleID, res.Version, res.Path, res.Size)
		run.Stage("downloaded")

		return res.Path, nil
	})
}

func (s *Server) handleDownloadAndDecrypt(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	var req downloadRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	if req.BundleID == "" && req.AppID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", errors.New("bundleId or appId is required"))
		return
	}

	title := "Download + decrypt " + firstNonEmpty(req.BundleID, req.AppID)

	s.startJob(w, jobs.KindDecrypt, title, func(ctx context.Context, run *jobs.Run) (string, error) {
		defer run.Close()

		res, err := s.opts.Service.DownloadAndDecrypt(ctx, decrypt.DownloadRequest{
			BundleID:  req.BundleID,
			AppID:     req.AppID,
			VersionID: req.VersionID,
		}, decrypt.DecryptOptions{SkipAppex: req.SkipAppex, KeepWatch: req.KeepWatch, AllSlices: req.AllSlices}, progressFor(run))
		if err != nil {
			return "", err
		}

		run.Logf("decrypted %d binaries (%d pages), verified: %v", res.Decrypt.Binaries, res.Decrypt.Pages, res.Decrypt.Verify.OK)
		run.Stage("verified")

		return res.Decrypt.OutputPath, nil
	})
}

type decryptRequest struct {
	Path      string `json:"path"`
	SkipAppex bool   `json:"skipAppex"`
	KeepWatch bool   `json:"keepWatch"`
	AllSlices bool   `json:"allSlices"`
}

func (s *Server) handleDecrypt(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	var req decryptRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	src, ok := s.opts.Layout.ResolveUserPath(req.Path)
	if !ok || !inBrowsableDir(s.opts.Layout, src) {
		writeError(w, http.StatusBadRequest, "bad_path", errors.New("path must be a file inside the data directory"))
		return
	}

	title := "Decrypt " + filepath.Base(src)

	s.startJob(w, jobs.KindDecrypt, title, func(ctx context.Context, run *jobs.Run) (string, error) {
		defer run.Close()

		res, err := s.opts.Service.Decrypt(ctx, src, decrypt.DecryptOptions{
			SkipAppex: req.SkipAppex,
			KeepWatch: req.KeepWatch,
			AllSlices: req.AllSlices,
		}, progressFor(run))
		if err != nil {
			return "", err
		}

		run.Logf("decrypted %d binaries (%d pages) -> %s", res.Binaries, res.Pages, res.OutputPath)
		run.Logf("verify: scanned=%d compared=%d ok=%v", res.Verify.Scanned, res.Verify.Compared, res.Verify.OK)
		run.Stage("verified")

		return res.OutputPath, nil
	})
}

type verifyRequest struct {
	Path   string `json:"path"`
	Source string `json:"source"`
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	var req verifyRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	outPath, ok := s.opts.Layout.ResolveUserPath(req.Path)
	if !ok || !inBrowsableDir(s.opts.Layout, outPath) {
		writeError(w, http.StatusBadRequest, "bad_path", errors.New("path must be a file inside the data directory"))
		return
	}

	srcPath := ""
	if req.Source != "" {
		var ok bool
		if srcPath, ok = s.opts.Layout.ResolveUserPath(req.Source); !ok || !inBrowsableDir(s.opts.Layout, srcPath) {
			writeError(w, http.StatusBadRequest, "bad_path", errors.New("source must be a file inside the data directory"))
			return
		}
	}

	res, err := s.opts.Session.VerifyIPA(outPath, srcPath)
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	summary := decrypt.VerifySummary{
		OK:             res.OK(),
		Scanned:        res.Scanned,
		Compared:       res.Compared,
		StillEncrypted: res.StillEncrypted,
		AllZeroCrypt:   res.AllZeroCrypt,
		Missing:        res.Missing,
		Skipped:        res.Skipped,
	}
	for _, m := range res.Mismatches {
		summary.Mismatches = append(summary.Mismatches, m.Name+": "+m.Reason)
	}

	writeJSON(w, http.StatusOK, summary)
}

// ---- uploads --------------------------------------------------------------

// maxUploadBytes caps an IPA upload at 4 GiB.
const maxUploadBytes = int64(4) << 30

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)

	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", errors.New("multipart field 'file' is required"))
		return
	}
	defer file.Close()

	name := decrypt.SafeFileName(filepath.Base(header.Filename))
	if !strings.HasSuffix(strings.ToLower(name), ".ipa") {
		name += ".ipa"
	}

	dst := filepath.Join(s.opts.Layout.Uploads, name)

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "upload", err)
		return
	}

	size, copyErr := io.Copy(out, file)
	closeErr := out.Close()

	if copyErr != nil || closeErr != nil {
		os.Remove(dst)
		writeError(w, http.StatusInternalServerError, "upload", errors.Join(copyErr, closeErr))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"path": dst,
		"name": name,
		"size": size,
	})
}

// ---- credentials ----------------------------------------------------------

func (s *Server) handleCredentialStatus(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	writeJSON(w, http.StatusOK, s.opts.Session.CredentialStatus())
}

func credentialKind(raw string) (session.CredentialKind, error) {
	switch session.CredentialKind(raw) {
	case session.CredentialStandard:
		return session.CredentialStandard, nil
	case session.CredentialArcade:
		return session.CredentialArcade, nil
	default:
		return "", fmt.Errorf("unknown credential kind %q", raw)
	}
}

func (s *Server) handleCredentialSave(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	kind, err := credentialKind(r.PathValue("kind"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var req struct {
		// Hex is the 16-byte credential as 32 hex characters.
		Hex string `json:"hex"`
		// Base64 is the same 16 raw bytes, base64-encoded: what the UI sends
		// when you pick a .bin file.
		Base64 string `json:"base64"`
		// File is a .bin path on the server, resolved under the data directory.
		File string `json:"file"`
	}
	if err := decodeJSON(r, &req, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	cred, err := credentialFromRequest(s.opts.Layout.Root, req.Hex, req.Base64, req.File)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	if err := s.opts.Session.SaveCredential(kind, cred); err != nil {
		s.writeEngineError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, s.opts.Session.CredentialStatus())
}

func (s *Server) handleCredentialDelete(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	kind, err := credentialKind(r.PathValue("kind"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err)
		return
	}

	if err := s.opts.Session.DeleteCredential(kind); err != nil {
		s.writeEngineError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, s.opts.Session.CredentialStatus())
}

// credentialFromRequest accepts the credential as hex, base64 (a picked .bin
// file) or a file path under the data directory, and returns its 16 bytes.
func credentialFromRequest(root, hexStr, b64, file string) ([]byte, error) {
	switch {
	case strings.TrimSpace(hexStr) != "":
		return parseHexCredential(hexStr)
	case strings.TrimSpace(b64) != "":
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("credential base64: %w", err)
		}

		return validateCredentialSize(raw)
	case strings.TrimSpace(file) != "":
		clean := filepath.Clean(file)
		if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return nil, errors.New("credential file must be inside the data directory")
		}

		data, err := os.ReadFile(filepath.Join(root, clean))
		if err != nil {
			return nil, fmt.Errorf("read credential file: %w", err)
		}

		return validateCredentialSize(data)
	default:
		return nil, errors.New("hex, base64 or file is required")
	}
}

func validateCredentialSize(raw []byte) ([]byte, error) {
	if len(raw) != 16 {
		return nil, fmt.Errorf("credential must be exactly 16 bytes, got %d", len(raw))
	}

	return raw, nil
}

// parseHexCredential decodes 32 hex characters into a 16-byte credential.
func parseHexCredential(raw string) ([]byte, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X"))
	if len(raw) != 32 {
		return nil, fmt.Errorf("credential must be 32 hex characters (16 bytes), got %d", len(raw))
	}

	out := make([]byte, 16)

	for i := range out {
		v, err := strconv.ParseUint(raw[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid hex at byte %d: %w", i, err)
		}

		out[i] = byte(v)
	}

	return out, nil
}

// ---- jobs -----------------------------------------------------------------

func (s *Server) handleJobs(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	if s.opts.Jobs == nil {
		writeJSON(w, http.StatusOK, map[string]any{"jobs": []jobs.Snapshot{}})
		return
	}

	list := s.opts.Jobs.List()
	for i := range list {
		s.attachOutputFile(&list[i])
	}

	writeJSON(w, http.StatusOK, map[string]any{"jobs": list})
}

// attachOutputFile exposes a job's result path relative to the data root so
// the UI can offer it for download through /api/files/.
func (s *Server) attachOutputFile(snap *jobs.Snapshot) {
	if snap.Output == "" {
		return
	}

	if rel := s.opts.Layout.Relative(snap.Output); !filepath.IsAbs(rel) {
		snap.OutputFile = rel
	}
}

func (s *Server) handleJob(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	if s.opts.Jobs == nil {
		writeError(w, http.StatusNotFound, "not_found", errors.New("job manager unavailable"))
		return
	}

	snap, ok := s.opts.Jobs.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", errors.New("unknown job"))
		return
	}

	s.attachOutputFile(&snap)

	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleJobLog(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	if s.opts.Jobs == nil {
		writeError(w, http.StatusNotFound, "not_found", errors.New("job manager unavailable"))
		return
	}

	// The whole log by default; ?max= caps it (in bytes) for very long jobs.
	maxBytes := int64(0)
	if v := r.URL.Query().Get("max"); v != "" {
		if n, perr := strconv.ParseInt(v, 10, 64); perr == nil && n > 0 {
			maxBytes = n
		}
	}

	text, err := s.opts.Jobs.Log(r.PathValue("id"), maxBytes)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"log": text})
}

func (s *Server) handleJobCancel(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	if s.opts.Jobs == nil || !s.opts.Jobs.Cancel(r.PathValue("id")) {
		writeError(w, http.StatusNotFound, "not_found", errors.New("job is not running"))
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// progressFor feeds a job both the live progress fields and its log: every
// stage is written down, and byte progress is logged at most once a second.
func progressFor(run *jobs.Run) decrypt.Progress {
	var (
		lastLog     time.Time
		lastPercent int64 = -1
	)

	return decrypt.Progress{
		Stage: func(stage string) {
			run.Stage(stage)
			run.Logf("%s", stage)
		},
		Detail: run.Logf,
		Bytes: func(cur, total int64) {
			run.Progress(cur, total)

			pct := int64(-1)
			if total > 0 {
				pct = cur * 100 / total
			}

			if time.Since(lastLog) < time.Second && cur != total && pct == lastPercent {
				return
			}

			lastLog, lastPercent = time.Now(), pct

			if total > 0 {
				run.Logf("progress: %s / %s (%d%%)", humanBytes(cur), humanBytes(total), pct)
			} else {
				run.Logf("progress: %s", humanBytes(cur))
			}
		},
	}
}

func humanBytes(n int64) string {
	const unit = 1024

	if n < unit {
		return fmt.Sprintf("%d B", n)
	}

	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}

	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// ---- files ----------------------------------------------------------------

type fileEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Dir     bool      `json:"dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
}

// browsableDirs lists the data subdirectories the file API exposes.
var browsableDirs = []string{portable.DirDownloads, portable.DirDecrypted, portable.DirUploads, portable.DirExports}

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	dir := r.URL.Query().Get("dir")
	if dir == "" {
		dir = "downloads"
	}

	abs, ok := s.opts.Layout.ResolveUserPath(dir)
	if !ok || !s.opts.Layout.Inside(abs) {
		writeError(w, http.StatusBadRequest, "bad_path", errors.New("dir must be inside the data directory"))
		return
	}

	entries, err := os.ReadDir(abs)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err)
		return
	}

	out := make([]fileEntry, 0, len(entries))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}

		info, err := e.Info()
		if err != nil {
			continue
		}

		full := filepath.Join(abs, e.Name())
		out = append(out, fileEntry{
			Name:    e.Name(),
			Path:    s.opts.Layout.Relative(full),
			Dir:     e.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"dir":     s.opts.Layout.Relative(abs),
		"roots":   browsableDirs,
		"entries": out,
	})
}

func (s *Server) handleFileGet(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	full, ok := s.opts.Layout.ResolveUserPath(r.PathValue("path"))
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_path", errors.New("path must be inside the data directory"))
		return
	}

	// Only user files, never the config, cookies or credentials.
	if !inBrowsableDir(s.opts.Layout, full) {
		writeError(w, http.StatusForbidden, "forbidden", errors.New("path is not user-visible"))
		return
	}

	info, err := os.Stat(full)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err)
		return
	}

	if info.IsDir() {
		writeError(w, http.StatusBadRequest, "bad_request", errors.New("path is a directory"))
		return
	}

	f, err := os.Open(full)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "file", err)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(full)))
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func (s *Server) handleFileDelete(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	full, ok := s.opts.Layout.ResolveUserPath(r.PathValue("path"))
	if !ok || !inBrowsableDir(s.opts.Layout, full) {
		writeError(w, http.StatusBadRequest, "bad_path", errors.New("path must be inside the data directory"))
		return
	}

	if err := os.Remove(full); err != nil {
		writeError(w, http.StatusNotFound, "not_found", err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func inBrowsableDir(l portable.Layout, full string) bool {
	for _, sub := range browsableDirs {
		base := filepath.Join(l.Root, sub)
		if rel, err := filepath.Rel(base, full); err == nil &&
			rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return true
		}
	}

	return false
}

// firstNonEmpty returns the first non-empty string.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

var _ = io.Discard
