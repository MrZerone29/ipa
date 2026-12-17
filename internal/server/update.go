package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/MrZerone29/ipa/internal/update"
)

// ---- self update ----------------------------------------------------------

type updateInfo struct {
	Current   string `json:"current"`
	Latest    string `json:"latest,omitempty"`
	Available bool   `json:"available"`
	URL       string `json:"url,omitempty"`
	Published string `json:"published,omitempty"`
	Asset     string `json:"asset,omitempty"`
	Notes     string `json:"notes,omitempty"`
}

type updateResult struct {
	From string `json:"from"`
	To   string `json:"to"`
	Exe  string `json:"exe"`
	// Bytes is the size of the downloaded binary.
	Bytes int64 `json:"bytes"`
	// Restart is always true: the running process keeps executing the old
	// binary until it is started again.
	Restart bool `json:"restart"`
}

func (s *Server) updateInfo(rel update.Release, available bool) updateInfo {
	info := updateInfo{
		Current:   s.opts.Updater.Current,
		Latest:    rel.Tag,
		Available: available,
		URL:       rel.HTMLURL,
		Published: rel.Published,
		Notes:     rel.Body,
	}

	if a, ok := rel.Asset(); ok {
		info.Asset = a.Name
	}

	return info
}

// handleUpdateCheck reports the latest GitHub release without installing it.
func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	rel, available, err := s.opts.Updater.Check(ctx)
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, s.updateInfo(rel, available))
}

// handleUpdateApply downloads the latest release and replaces the executable.
// The new binary takes effect on the next start.
func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", errors.New("invalid or missing token"))
		return
	}

	force := r.URL.Query().Get("force") == "1"

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()

	res, err := s.opts.Updater.Apply(ctx, force)
	if err != nil {
		s.writeEngineError(w, err)
		return
	}

	s.log.Printf("update: installed %s over %s at %s (%d bytes)", res.To, res.From, res.Exe, res.Bytes)

	writeJSON(w, http.StatusOK, updateResult{From: res.From, To: res.To, Exe: res.Exe, Bytes: res.Bytes, Restart: true})
}
