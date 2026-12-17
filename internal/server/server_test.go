package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MrZerone29/ipa/internal/engine/decrypt"
	"github.com/MrZerone29/ipa/internal/engine/jobs"
	"github.com/MrZerone29/ipa/internal/engine/session"
	"github.com/MrZerone29/ipa/internal/fixtures"
	"github.com/MrZerone29/ipa/internal/portable"
)

// testServer builds a fully wired server on a temp data directory with no
// embedded UI.
func testServer(t *testing.T, token string) (*Server, portable.Layout) {
	t.Helper()

	layout, err := portable.PrepareAt(t.TempDir())
	if err != nil {
		t.Fatalf("prepare layout: %v", err)
	}

	sess, err := session.Open(layout)
	if err != nil {
		t.Fatalf("open session: %v", err)
	}

	mgr, err := jobs.NewManager(filepath.Join(layout.Logs, "jobs"), 10)
	if err != nil {
		t.Fatalf("jobs manager: %v", err)
	}

	t.Cleanup(mgr.Close)

	srv := New(Options{
		Layout:  layout,
		Session: sess,
		Service: decrypt.New(sess, layout),
		Jobs:    mgr,
		Token:   token,
		Logger:  log.New(io.Discard, "", 0),
	})

	return srv, layout
}

// do runs one request against the test server.
func do(t *testing.T, srv *Server, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader

	switch b := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(b)
	case io.Reader:
		reader = b
	default:
		data, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}

		reader = bytes.NewReader(data)
	}

	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()

	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}

	return v
}

func TestStatus(t *testing.T) {
	srv, layout := testServer(t, "")

	rec := do(t, srv, "GET", "/api/status", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}

	st := decodeBody[statusResponse](t, rec)
	if st.DataDir != layout.Root {
		t.Errorf("dataDir = %q, want %q", st.DataDir, layout.Root)
	}

	if st.Account != nil {
		t.Errorf("account = %+v, want none", st.Account)
	}
}

func TestTokenRequired(t *testing.T) {
	srv, _ := testServer(t, "sekret")

	if rec := do(t, srv, "GET", "/api/status", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("without token: status = %d, want 401", rec.Code)
	}

	if rec := do(t, srv, "GET", "/api/status", nil, map[string]string{"X-IPA-Token": "wrong"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status = %d, want 401", rec.Code)
	}

	if rec := do(t, srv, "GET", "/api/status", nil, map[string]string{"X-IPA-Token": "sekret"}); rec.Code != http.StatusOK {
		t.Fatalf("right token: status = %d, want 200", rec.Code)
	}

	if rec := do(t, srv, "GET", "/api/status?token=sekret", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("query token: status = %d, want 200", rec.Code)
	}
}

func TestCredentialLifecycle(t *testing.T) {
	srv, _ := testServer(t, "")

	hexCred := "30313233343536373839616263646566"

	rec := do(t, srv, "PUT", "/api/credentials/standard", map[string]string{"hex": hexCred}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: status = %d, body %s", rec.Code, rec.Body)
	}

	st := decodeBody[session.CredentialStatus](t, rec)
	if !st.Standard {
		t.Errorf("standard = false after save")
	}

	if rec := do(t, srv, "GET", "/api/credentials", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("status: %d", rec.Code)
	}

	// Invalid input is rejected.
	if rec := do(t, srv, "PUT", "/api/credentials/standard", map[string]string{"hex": "zz"}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad hex: status = %d, want 400", rec.Code)
	}

	if rec := do(t, srv, "PUT", "/api/credentials/standard", map[string]string{"base64": "MDEyMzQ1Njc4OWFiY2RlZg=="}, nil); rec.Code != http.StatusOK {
		t.Fatalf("base64 credential: %d %s", rec.Code, rec.Body)
	}

	if rec := do(t, srv, "PUT", "/api/credentials/standard", map[string]string{"base64": "c2hvcnQ="}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("short base64 credential = %d, want 400", rec.Code)
	}

	if rec := do(t, srv, "PUT", "/api/credentials/standard", map[string]string{"file": "../../etc/passwd"}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("escaping credential file = %d, want 400", rec.Code)
	}

	if rec := do(t, srv, "PUT", "/api/credentials/weird", map[string]string{"hex": hexCred}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("bad kind: status = %d, want 400", rec.Code)
	}

	if rec := do(t, srv, "DELETE", "/api/credentials/standard", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: status = %d", rec.Code)
	}

	if st := decodeBody[session.CredentialStatus](t, do(t, srv, "GET", "/api/credentials", nil, nil)); st.Standard {
		t.Errorf("standard = true after delete")
	}
}

func TestUploadDecryptVerify(t *testing.T) {
	srv, _ := testServer(t, "")

	// The credential the fixture IPA was wrapped against.
	credHex := fmt.Sprintf("%x", fixtures.Credential)
	if rec := do(t, srv, "PUT", "/api/credentials/standard", map[string]string{"hex": credHex}, nil); rec.Code != http.StatusOK {
		t.Fatalf("save credential: %d %s", rec.Code, rec.Body)
	}

	ipa, err := fixtures.EncryptedIPA("com.example.demo", "1.2.3", "Demo")
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}

	// Multipart upload.
	var buf bytes.Buffer

	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", "demo.ipa")
	if err != nil {
		t.Fatalf("multipart: %v", err)
	}

	if _, err := part.Write(ipa); err != nil {
		t.Fatalf("multipart: %v", err)
	}

	mw.Close()

	req := httptest.NewRequest("POST", "/api/uploads", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: status = %d, body %s", rec.Code, rec.Body)
	}

	up := decodeBody[map[string]any](t, rec)
	uploadPath, _ := up["path"].(string)

	if _, err := os.Stat(uploadPath); err != nil {
		t.Fatalf("uploaded file missing: %v", err)
	}

	// Start the decrypt job.
	rec = do(t, srv, "POST", "/api/decrypt", map[string]string{"path": "uploads/demo.ipa"}, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("decrypt: status = %d, body %s", rec.Code, rec.Body)
	}

	job := decodeBody[jobs.Snapshot](t, rec)

	// Wait for the job to finish.
	var snap jobs.Snapshot

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		rec = do(t, srv, "GET", "/api/jobs/"+job.ID, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("job: status = %d", rec.Code)
		}

		snap = decodeBody[jobs.Snapshot](t, rec)
		if snap.State == jobs.StateDone || snap.State == jobs.StateFailed {
			break
		}

		time.Sleep(20 * time.Millisecond)
	}

	if snap.State != jobs.StateDone {
		logText := ""

		if rec := do(t, srv, "GET", "/api/jobs/"+job.ID+"/log", nil, nil); rec.Code == http.StatusOK {
			logText = decodeBody[map[string]string](t, rec)["log"]
		}

		t.Fatalf("job state = %s (error %q), log:\n%s", snap.State, snap.Error, logText)
	}

	if snap.Output == "" {
		t.Fatalf("job produced no output path")
	}

	// The output is listed and downloadable.
	rec = do(t, srv, "GET", "/api/files?dir=decrypted", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("files: status = %d", rec.Code)
	}

	list := decodeBody[struct {
		Entries []fileEntry `json:"entries"`
	}](t, rec)

	if len(list.Entries) != 1 {
		t.Fatalf("decrypted files = %d, want 1", len(list.Entries))
	}

	rec = do(t, srv, "GET", "/api/files/"+list.Entries[0].Path, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("download: status = %d", rec.Code)
	}

	if rec.Body.Len() == 0 {
		t.Fatalf("downloaded file is empty")
	}

	// Verification against the source upload passes.
	rec = do(t, srv, "POST", "/api/verify", map[string]string{
		"path":   list.Entries[0].Path,
		"source": "uploads/demo.ipa",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify: status = %d, body %s", rec.Code, rec.Body)
	}

	summary := decodeBody[decrypt.VerifySummary](t, rec)
	if !summary.OK || summary.Compared != 1 {
		t.Errorf("verify = %+v, want ok with 1 compared", summary)
	}

	// Deleting removes it.
	if rec := do(t, srv, "DELETE", "/api/files/"+list.Entries[0].Path, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete: status = %d", rec.Code)
	}
}

func TestPathEscapeRejected(t *testing.T) {
	srv, _ := testServer(t, "")

	// A traversal attempt in a file download.
	if rec := do(t, srv, "GET", "/api/files/..%2F..%2Fetc%2Fpasswd", nil, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("traversal download: status = %d, want 400", rec.Code)
	}

	// Config and credentials are inside the data root but not user-visible.
	if rec := do(t, srv, "GET", "/api/files/config/config.json", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("config download: status = %d, want 403", rec.Code)
	}

	if rec := do(t, srv, "GET", "/api/files/credentials/local.bin", nil, nil); rec.Code != http.StatusForbidden {
		t.Errorf("credential download: status = %d, want 403", rec.Code)
	}

	// Decrypting a config file is refused.
	if rec := do(t, srv, "POST", "/api/decrypt", map[string]string{"path": "config/config.json"}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("decrypt config: status = %d, want 400", rec.Code)
	}
}

func TestJobsListEmpty(t *testing.T) {
	srv, _ := testServer(t, "")

	rec := do(t, srv, "GET", "/api/jobs", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}

	out := decodeBody[struct {
		Jobs []jobs.Snapshot `json:"jobs"`
	}](t, rec)
	if len(out.Jobs) != 0 {
		t.Errorf("jobs = %d, want 0", len(out.Jobs))
	}

	if rec := do(t, srv, "GET", "/api/jobs/nope", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown job: status = %d, want 404", rec.Code)
	}
}

func TestJobOutputFileDownloadable(t *testing.T) {
	srv, layout := testServer(t, "")

	outPath := filepath.Join(layout.Decrypted, "app.decrypted.ipa")
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(outPath, []byte("fake ipa"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := srv.opts.Jobs.Start(jobs.KindDecrypt, "decrypt app", func(ctx context.Context, run *jobs.Run) (string, error) {
		return outPath, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := srv.opts.Jobs.Wait(ctx, snap.ID); err != nil {
		t.Fatal(err)
	}

	rec := do(t, srv, "GET", "/api/jobs/"+snap.ID, nil, nil)
	job := decodeBody[jobs.Snapshot](t, rec)
	if job.OutputFile != "decrypted/app.decrypted.ipa" {
		t.Fatalf("outputFile = %q", job.OutputFile)
	}

	rec = do(t, srv, "GET", "/api/files/decrypted/app.decrypted.ipa", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "fake ipa" {
		t.Fatalf("download: status %d body %q", rec.Code, rec.Body.String())
	}
}

func TestJobLogEndpointReturnsFullLog(t *testing.T) {
	srv, _ := testServer(t, "")

	snap, err := srv.opts.Jobs.Start(jobs.KindDownload, "download app", func(ctx context.Context, run *jobs.Run) (string, error) {
		defer run.Close()

		p := progressFor(run)
		p.Stage("downloading")
		run.Logf("ticket: Example 1.0, 10 bytes")
		p.Bytes(10, 10)

		return "downloads/app.ipa", nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := srv.opts.Jobs.Wait(ctx, snap.ID); err != nil {
		t.Fatal(err)
	}

	rec := do(t, srv, "GET", "/api/jobs/"+snap.ID+"/log", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"downloading", "ticket: Example 1.0, 10 bytes", "done: downloads/app.ipa"} {
		if !strings.Contains(body["log"], want) {
			t.Fatalf("log missing %q: %q", want, body["log"])
		}
	}

	// ?max= caps the returned tail.
	rec = do(t, srv, "GET", "/api/jobs/"+snap.ID+"/log?max=30", nil, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}

	if len(body["log"]) > 30 {
		t.Fatalf("max not applied: %d bytes", len(body["log"]))
	}
}

func TestSearchNeedsAccount(t *testing.T) {
	srv, _ := testServer(t, "")

	rec := do(t, srv, "GET", "/api/search?q=test", nil, nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}

	// Missing q is a client error, but auth is checked first; with a term the
	// account check wins, so exercise the missing-q branch via the decoder.
	rec = do(t, srv, "GET", "/api/search", nil, nil)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
		t.Fatalf("no q: status = %d", rec.Code)
	}
}
