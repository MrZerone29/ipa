package decrypt

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"

	decfairplay "github.com/MrZerone29/ipa/engine/ipadecrypt/app/fairplay"
	decpipeline "github.com/MrZerone29/ipa/engine/ipadecrypt/app/pipeline"

	"github.com/MrZerone29/ipa/internal/fixtures"
)

// writeFile stores data in a temp dir and returns its path.
func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}

	return path
}

// TestDecryptFixtureRoundTrip decrypts a synthesized encrypted IPA and checks
// the output both with the pipeline verifier and by comparing the decrypted
// crypt region to the original plaintext.
func TestDecryptFixtureRoundTrip(t *testing.T) {
	dir := t.TempDir()

	data, err := fixtures.EncryptedIPA("com.example.demo", "1.2.3", "Demo")
	if err != nil {
		t.Fatalf("build fixture: %v", err)
	}

	src := writeFile(t, dir, "demo.ipa", data)

	var out bytes.Buffer

	summary, err := decfairplay.Decrypt(src, &out, decfairplay.Credentials{Standard: fixtures.Credential}, false, false, false)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	if summary.Binaries != 1 {
		t.Fatalf("binaries = %d, want 1", summary.Binaries)
	}

	dst := writeFile(t, dir, "demo.decrypted.ipa", out.Bytes())

	verify, err := decpipeline.Verify(dst, src, false)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}

	if !verify.OK() {
		t.Fatalf("verify failed: %+v", verify)
	}

	if verify.Compared != 1 {
		t.Fatalf("compared = %d, want 1", verify.Compared)
	}

	// The decrypted executable must equal the original plaintext Mach-O,
	// except for the cryptid byte, which decryption zeroes by design.
	want, err := fixtures.Build(fixtures.Image{CryptPages: 2, CodeSize: fixtures.PageSize})
	if err != nil {
		t.Fatalf("rebuild: %v", err)
	}

	got := readEntry(t, dst, "Payload/Demo.app/Demo")
	if len(got) != len(want.Data) {
		t.Fatalf("decrypted binary is %d bytes, want %d", len(got), len(want.Data))
	}

	expected := append([]byte{}, want.Data...)
	expected[want.CryptidOffset] = 0

	if !bytes.Equal(got, expected) {
		for i := range got {
			if got[i] != expected[i] {
				t.Fatalf("decrypted binary differs from the original plaintext at offset %d: got %02x want %02x", i, got[i], expected[i])
			}
		}
	}
}

// readEntry returns one zip entry's content.
func readEntry(t *testing.T, ipaPath, name string) []byte {
	t.Helper()

	zr, err := zip.OpenReader(ipaPath)
	if err != nil {
		t.Fatalf("open %s: %v", ipaPath, err)
	}
	defer zr.Close()

	for _, f := range zr.File {
		if f.Name != name {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", name, err)
		}
		defer rc.Close()

		var buf bytes.Buffer
		if _, err := buf.ReadFrom(rc); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}

		return buf.Bytes()
	}

	t.Fatalf("entry %s not found", name)

	return nil
}

// TestDecryptWrongCredential never produces a "successful" output with a
// mismatched credential.
func TestDecryptWrongCredential(t *testing.T) {
	dir := t.TempDir()

	data, err := fixtures.EncryptedIPA("com.example.demo", "1.2.3", "Demo")
	if err != nil {
		t.Fatalf("build fixture: %v", err)
	}

	src := writeFile(t, dir, "demo.ipa", data)

	var out bytes.Buffer

	wrong := append([]byte{}, fixtures.Credential...)
	wrong[0] ^= 0xff

	_, err = decfairplay.Decrypt(src, &out, decfairplay.Credentials{Standard: wrong}, false, false, false)
	if err == nil {
		t.Fatal("decrypt with a wrong credential unexpectedly succeeded")
	}
}

func TestSafeFileName(t *testing.T) {
	cases := map[string]string{
		"com.example.app_1.0.ipa": "com.example.app_1.0.ipa",
		"../../etc/passwd":        "etc_passwd",
		"a b:c*d.ipa":             "a_b_c_d.ipa",
		"":                        "file",
		"..":                      "file",
	}

	for in, want := range cases {
		if got := SafeFileName(in); got != want {
			t.Errorf("SafeFileName(%q) = %q, want %q", in, got, want)
		}
	}
}
