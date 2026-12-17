package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/MrZerone29/ipa/internal/update"
)

// fakeRelease serves the latest-release API, the platform asset and its
// checksums from one httptest server.
func fakeRelease(t *testing.T, tag string, payload []byte) *httptest.Server {
	t.Helper()

	var srv *httptest.Server

	asset := update.AssetName()

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/"+update.Owner+"/"+update.Repo+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(update.Release{
			Tag:     tag,
			HTMLURL: "https://example.invalid/releases/" + tag,
			Assets: []update.Asset{
				{Name: asset, Size: int64(len(payload)), DownloadURL: srv.URL + "/download/" + asset},
				{Name: "checksums.txt", DownloadURL: srv.URL + "/download/checksums.txt"},
			},
		})
	})
	mux.HandleFunc("/download/"+asset, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/download/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256(payload)
		fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), asset)
	})

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return srv
}

// updateServer wires a server whose updater talks to srv and replaces a
// throwaway executable instead of the test binary.
func updateServer(t *testing.T, gh *httptest.Server, current string) (*Server, string) {
	t.Helper()

	srv, _ := testServer(t, "")

	exe := filepath.Join(t.TempDir(), "ipa")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}

	srv.opts.Updater = &update.Updater{
		Current:    current,
		APIBase:    gh.URL,
		TempDir:    t.TempDir(),
		Executable: func() (string, error) { return exe, nil },
	}

	return srv, exe
}

func doJSON(t *testing.T, srv *Server, method, target string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, nil)
	srv.ServeHTTP(rec, req)

	var body map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode %s %s: %v (%s)", method, target, err, rec.Body.String())
		}
	}

	return rec, body
}

func TestUpdateCheckEndpoint(t *testing.T) {
	gh := fakeRelease(t, "v5.2", []byte("new"))
	srv, _ := updateServer(t, gh, "v5.1")

	rec, body := doJSON(t, srv, http.MethodGet, "/api/update")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	if body["current"] != "v5.1" || body["latest"] != "v5.2" || body["available"] != true {
		t.Fatalf("body = %v", body)
	}

	if body["asset"] != update.AssetName() {
		t.Fatalf("asset = %v, want %s", body["asset"], update.AssetName())
	}
}

func TestUpdateApplyEndpointReplacesExecutable(t *testing.T) {
	payload := []byte("fresh binary")
	gh := fakeRelease(t, "v5.2", payload)
	srv, exe := updateServer(t, gh, "v5.1")

	rec, body := doJSON(t, srv, http.MethodPost, "/api/update")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	if body["from"] != "v5.1" || body["to"] != "v5.2" || body["restart"] != true {
		t.Fatalf("body = %v", body)
	}

	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, payload) {
		t.Fatalf("executable = %q", got)
	}
}

func TestUpdateApplyEndpointRequiresNewerRelease(t *testing.T) {
	gh := fakeRelease(t, "v5.1", []byte("same"))
	srv, exe := updateServer(t, gh, "v5.1")

	rec, _ := doJSON(t, srv, http.MethodPost, "/api/update")
	if rec.Code == http.StatusOK {
		t.Fatalf("apply without a newer release succeeded: %s", rec.Body.String())
	}

	got, _ := os.ReadFile(exe)
	if string(got) != "old" {
		t.Fatalf("executable was modified: %q", got)
	}
}

func TestUpdateEndpointsNeedToken(t *testing.T) {
	gh := fakeRelease(t, "v5.2", []byte("new"))

	srv, _ := testServer(t, "secret")
	srv.opts.Updater = &update.Updater{Current: "v5.1", APIBase: gh.URL}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec, _ := doJSON(t, srv, method, "/api/update")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token: status %d", method, rec.Code)
		}
	}
}
