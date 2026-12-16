package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUsageAndVersion exercises the pure CLI surface that needs no network.
func TestUsageAndVersion(t *testing.T) {
	var out, errOut bytes.Buffer

	if code := run([]string{"version"}, &out, &errOut); code != exitOK {
		t.Fatalf("version: exit %d, stderr %s", code, errOut.String())
	}

	if !strings.HasPrefix(out.String(), "ipa ") {
		t.Errorf("version output = %q", out.String())
	}

	out.Reset()

	if code := run([]string{"help"}, &out, &errOut); code != exitOK {
		t.Fatalf("help: exit %d", code)
	}

	if !strings.Contains(out.String(), "web UI") {
		t.Errorf("help output misses the web UI mention: %q", out.String())
	}

	out.Reset()
	errOut.Reset()

	if code := run([]string{"bogus-command"}, &out, &errOut); code != exitUsage {
		t.Fatalf("unknown command: exit %d, want %d", code, exitUsage)
	}

	out.Reset()
	errOut.Reset()

	if code := run([]string{"versions"}, &out, &errOut); code != exitUsage {
		t.Fatalf("versions without an app: exit %d, want %d", code, exitUsage)
	}

	if !strings.Contains(errOut.String(), "needs an app") {
		t.Errorf("versions usage error = %q", errOut.String())
	}
}

func TestHexAndNumericHelpers(t *testing.T) {
	if !isHex("0123abcdef") || isHex("0123xyz") {
		t.Error("isHex misclassifies")
	}

	if !isNumeric("123") || isNumeric("12a") || isNumeric("") {
		t.Error("isNumeric misclassifies")
	}
}

func TestReadCredential(t *testing.T) {
	cred, err := readCredential("", "30313233343536373839616263646566")
	if err != nil {
		t.Fatalf("hex credential: %v", err)
	}

	if len(cred) != 16 {
		t.Fatalf("credential length = %d, want 16", len(cred))
	}

	if _, err := readCredential("", "/nonexistent/file"); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}

func TestReadCredentialImportsBinFile(t *testing.T) {
	root := t.TempDir()
	want := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

	if err := os.MkdirAll(filepath.Join(root, "credentials"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(root, "credentials", "123.bin"), want, 0o600); err != nil {
		t.Fatal(err)
	}

	// A relative name resolves under the data dir's credentials folder.
	got, err := readCredential(root, "123.bin")
	if err != nil {
		t.Fatalf("import from data dir: %v", err)
	}

	if string(got) != string(want) {
		t.Fatalf("credential = %x, want %x", got, want)
	}

	// An absolute path works as-is.
	if got, err := readCredential(root, filepath.Join(root, "credentials", "123.bin")); err != nil || string(got) != string(want) {
		t.Fatalf("import by absolute path: %x, %v", got, err)
	}

	// Wrong sizes are rejected with the file name.
	short := filepath.Join(root, "short.bin")
	if err := os.WriteFile(short, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := readCredential(root, short); err == nil || !strings.Contains(err.Error(), "16 bytes") {
		t.Fatalf("short file error = %v, want a 16-byte complaint", err)
	}
}
