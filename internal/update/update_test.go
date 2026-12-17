package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v5.1", "v5", 1},
		{"v5", "v5.0.0", 0},
		{"v5.1.0", "v5.1", 0},
		{"v5.0", "v5.1", -1},
		{"v6", "v5.9.9", 1},
		{"5.1", "v5.1-rc1", 0},
		{"v10.0", "v9.9", 1},
		{"garbage", "v5", 0},
		{"v1.0.0+build7", "v1.0.0", 0},
	}

	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestIsDev(t *testing.T) {
	for v, want := range map[string]bool{"dev": true, "": true, " v5.1 ": false, "v5.1": false} {
		if got := IsDev(v); got != want {
			t.Errorf("IsDev(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestAssetNameMatchesPlatform(t *testing.T) {
	name := AssetName()
	if !strings.HasPrefix(name, "ipa-") {
		t.Fatalf("AssetName() = %q", name)
	}

	rel := Release{Assets: []Asset{{Name: name, DownloadURL: "u"}}}
	if a, ok := rel.Asset(); !ok || a.DownloadURL != "u" {
		t.Fatalf("Asset() = %+v, %v", a, ok)
	}

	if _, ok := (Release{Assets: []Asset{{Name: "other"}}}).Asset(); ok {
		t.Fatal("Asset() matched a foreign asset")
	}

	if got := (Release{}).ChecksumURL(); got != "" {
		t.Fatalf("ChecksumURL() = %q", got)
	}

	if got := (Release{Assets: []Asset{{Name: "checksums.txt", DownloadURL: "cu"}}}).ChecksumURL(); got != "cu" {
		t.Fatalf("ChecksumURL() = %q", got)
	}
}

// fakeGitHub serves the latest-release API plus one asset and checksums.txt.
func fakeGitHub(t *testing.T, tag string, assetName string, content []byte, checksum bool) *httptest.Server {
	t.Helper()

	var srv *httptest.Server

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/"+Owner+"/"+Repo+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		rel := Release{
			Tag:     tag,
			HTMLURL: "https://github.com/" + Owner + "/" + Repo + "/releases/tag/" + tag,
			Assets: []Asset{{
				Name:        assetName,
				DownloadURL: srv.URL + "/download/" + assetName,
			}},
		}

		if checksum {
			sum := sha256.Sum256(content)
			rel.Assets = append(rel.Assets, Asset{
				Name:        "checksums.txt",
				DownloadURL: srv.URL + "/download/checksums.txt",
			})
			mux.HandleFunc("/download/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), assetName)
			})
		}

		_ = json.NewEncoder(w).Encode(rel)
	})
	mux.HandleFunc("/download/"+assetName, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content)
	})

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return srv
}

// copyExe writes a stand-in executable and returns its path.
func copyExe(t *testing.T) string {
	t.Helper()

	exe := filepath.Join(t.TempDir(), "ipa")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	return exe
}

func TestCheckFindsNewerRelease(t *testing.T) {
	srv := fakeGitHub(t, "v5.2", AssetName(), []byte("new"), true)
	u := &Updater{Current: "v5.1", APIBase: srv.URL}

	rel, available, err := u.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if rel.Tag != "v5.2" || !available {
		t.Fatalf("got %q available=%v", rel.Tag, available)
	}
}

func TestCheckTreatsDevAsOutdatedAndSameAsCurrent(t *testing.T) {
	srv := fakeGitHub(t, "v5.1", AssetName(), []byte("new"), false)

	if _, available, err := (&Updater{Current: "dev", APIBase: srv.URL}).Check(context.Background()); err != nil || !available {
		t.Fatalf("dev build: available=%v err=%v", available, err)
	}

	if _, available, err := (&Updater{Current: "v5.1", APIBase: srv.URL}).Check(context.Background()); err != nil || available {
		t.Fatalf("same version: available=%v err=%v", available, err)
	}
}

func TestApplyReplacesExecutableAndCleansTemp(t *testing.T) {
	payload := []byte("brand new binary")
	srv := fakeGitHub(t, "v5.2", AssetName(), payload, true)

	exe := copyExe(t)
	tempRoot := t.TempDir()

	u := &Updater{
		Current:      "v5.1",
		APIBase:      srv.URL,
		TempDir:      tempRoot,
		Executable:   func() (string, error) { return exe, nil },
		DownloadBase: srv.URL,
	}

	res, err := u.Apply(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}

	if res.From != "v5.1" || res.To != "v5.2" || res.Bytes != int64(len(payload)) {
		t.Fatalf("unexpected result %+v", res)
	}

	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != string(payload) {
		t.Fatalf("executable content = %q", got)
	}

	entries, err := os.ReadDir(tempRoot)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 0 {
		t.Fatalf("temp dir not cleaned: %v", entries)
	}
}

func TestApplyRejectsChecksumMismatch(t *testing.T) {
	var srv *httptest.Server

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/"+Owner+"/"+Repo+"/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Release{Tag: "v5.2", Assets: []Asset{
			{Name: AssetName(), DownloadURL: srv.URL + "/bin"},
			{Name: "checksums.txt", DownloadURL: srv.URL + "/sums"},
		}})
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("tampered")) })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte("payload"))
		fmt.Fprintf(w, "%s  %s\n", hex.EncodeToString(sum[:]), AssetName())
	})

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	exe := copyExe(t)
	u := &Updater{Current: "v5.1", APIBase: srv.URL, TempDir: t.TempDir(), Executable: func() (string, error) { return exe, nil }}

	if _, err := u.Apply(context.Background(), false); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("err = %v, want checksum mismatch", err)
	}

	got, _ := os.ReadFile(exe)
	if string(got) != "old binary" {
		t.Fatalf("executable was modified: %q", got)
	}
}

func TestApplyRefusesWhenCurrentAndWithoutAsset(t *testing.T) {
	srv := fakeGitHub(t, "v5.1", AssetName(), []byte("x"), false)
	exe := copyExe(t)

	u := &Updater{Current: "v5.1", APIBase: srv.URL, TempDir: t.TempDir(), Executable: func() (string, error) { return exe, nil }}

	if _, err := u.Apply(context.Background(), false); err == nil || !strings.Contains(err.Error(), "already up to date") {
		t.Fatalf("err = %v", err)
	}

	// A newer release with no matching asset must fail before touching the exe.
	noAsset := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Release{Tag: "v9", Assets: []Asset{{Name: "ipa-other-arch"}}})
	}))
	t.Cleanup(noAsset.Close)

	u.APIBase = noAsset.URL
	if _, err := u.Apply(context.Background(), true); err == nil || !strings.Contains(err.Error(), "no build for") {
		t.Fatalf("err = %v", err)
	}

	got, _ := os.ReadFile(exe)
	if string(got) != "old binary" {
		t.Fatalf("executable was modified: %q", got)
	}
}

func TestLatestRejectsPrereleaseAndBadStatus(t *testing.T) {
	pre := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Release{Tag: "v9", Prerelease: true})
	}))
	t.Cleanup(pre.Close)

	if _, err := (&Updater{Current: "v5.1", APIBase: pre.URL}).Latest(context.Background()); err == nil {
		t.Fatal("pre-release accepted")
	}

	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	t.Cleanup(broken.Close)

	if _, err := (&Updater{Current: "v5.1", APIBase: broken.URL}).Latest(context.Background()); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}
