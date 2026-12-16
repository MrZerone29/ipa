package main

import (
	"bytes"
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
	cred, err := readCredential("30313233343536373839616263646566")
	if err != nil {
		t.Fatalf("hex credential: %v", err)
	}

	if len(cred) != 16 {
		t.Fatalf("credential length = %d, want 16", len(cred))
	}

	if _, err := readCredential("/nonexistent/file"); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}
