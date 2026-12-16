package portable

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareAtCreatesLayout(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nested", "data")

	l, err := PrepareAt(root)
	if err != nil {
		t.Fatal(err)
	}

	want, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}

	if l.Root != want {
		t.Fatalf("root = %q, want %q", l.Root, want)
	}

	for _, dir := range []string{l.Config, l.Cookies, l.Credentials, l.Cache, l.Downloads, l.Decrypted, l.Uploads, l.Exports, l.Logs, l.Web} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}

		if !info.IsDir() {
			t.Fatalf("%s is not a directory", dir)
		}

		if !l.Inside(dir) {
			t.Fatalf("%s not reported inside root", dir)
		}
	}

	// PrepareAt is idempotent.
	if _, err := PrepareAt(root); err != nil {
		t.Fatalf("second PrepareAt: %v", err)
	}
}

func TestInsideRejectsTraversal(t *testing.T) {
	root := t.TempDir()

	l, err := PrepareAt(root)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path string
		want bool
	}{
		{l.Root, true},
		{filepath.Join(l.Root, "downloads", "a.ipa"), true},
		{filepath.Join(l.Root, "downloads", "..", "config", "x.json"), true},
		{filepath.Join(l.Root, ".."), false},
		{filepath.Join(l.Root, "..", "escape"), false},
		{"/etc/passwd", false},
		{l.Root + "-evil", false},
	}

	for _, tc := range cases {
		if got := l.Inside(tc.path); got != tc.want {
			t.Errorf("Inside(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestResolveUserPath(t *testing.T) {
	l, err := PrepareAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	abs, ok := l.ResolveUserPath("downloads/app.ipa")
	if !ok {
		t.Fatal("relative path inside root rejected")
	}

	if abs != filepath.Join(l.Root, "downloads", "app.ipa") {
		t.Fatalf("resolved %q", abs)
	}

	if _, ok := l.ResolveUserPath("../../etc/passwd"); ok {
		t.Fatal("traversal accepted")
	}

	if _, ok := l.ResolveUserPath("/etc/passwd"); ok {
		t.Fatal("outside absolute path accepted")
	}

	if _, ok := l.ResolveUserPath(""); ok {
		t.Fatal("empty path accepted")
	}
}

func TestRelative(t *testing.T) {
	l, err := PrepareAt(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if got := l.Relative(filepath.Join(l.Root, "decrypted", "x.ipa")); got != "decrypted/x.ipa" {
		t.Fatalf("Relative = %q", got)
	}

	outside := filepath.Join(filepath.Dir(l.Root), "other.ipa")
	if got := l.Relative(outside); got != filepath.ToSlash(outside) {
		t.Fatalf("Relative outside = %q", got)
	}
}

func TestResolveEnvOverride(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(EnvDataDir, dir)

	got, err := Resolve()
	if err != nil {
		t.Fatal(err)
	}

	if got != dir {
		t.Fatalf("Resolve = %q, want %q", got, dir)
	}
}

func TestResolveDefaultsNextToExecutable(t *testing.T) {
	t.Setenv(EnvDataDir, "")

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}

	got, err := Resolve()
	if err != nil {
		t.Fatal(err)
	}

	if want := filepath.Join(filepath.Dir(exe), DataDirName); got != want {
		t.Fatalf("Resolve = %q, want %q", got, want)
	}
}
