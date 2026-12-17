package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/MrZerone29/ipa/internal/engine/decrypt"
	"github.com/MrZerone29/ipa/internal/engine/session"
	"github.com/MrZerone29/ipa/internal/server"
	"github.com/MrZerone29/ipa/internal/update"
)

// randomToken returns 128 bits of randomness as hex.
func randomToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}

	return hex.EncodeToString(b[:]), nil
}

// openURL launches the default browser, best effort.
func openURL(url string) {
	var cmd *exec.Cmd

	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}

	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// ---- login / logout ------------------------------------------------------

func loginCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("login", flag.ContinueOnError)
	fl.SetOutput(stderr)

	email := fl.String("email", "", "Apple ID email")
	password := fl.String("password", "", "Apple ID password (prefer stdin prompts)")
	authCode := fl.String("auth-code", "", "two-factor code, if Apple asks for one")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	in := session.LoginInput{Email: *email, Password: *password, AuthCode: *authCode}

	reader := bufio.NewReader(os.Stdin)

	if in.Email == "" {
		fmt.Fprint(stdout, "Apple ID: ")

		line, err := reader.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintf(stderr, "ipa: read email: %v\n", err)

			return exitFail
		}

		in.Email = strings.TrimSpace(line)
	}

	if in.Password == "" {
		pw, err := readPassword("Password: ")
		if err != nil {
			fmt.Fprintf(stderr, "ipa: read password: %v\n", err)

			return exitFail
		}

		in.Password = pw
	}

	res, err := a.session.Login(in, func(stage string) {
		fmt.Fprintf(stdout, "  %s…\n", stage)
	})
	if err != nil {
		fmt.Fprintf(stderr, "ipa: login failed: %v\n", err)

		return exitFail
	}

	if res.AuthCodeRequired {
		fmt.Fprint(stdout, "Two-factor code: ")

		line, _ := reader.ReadString('\n')
		in.AuthCode = strings.TrimSpace(line)

		res, err = a.session.Login(in, func(stage string) {
			fmt.Fprintf(stdout, "  %s…\n", stage)
		})
		if err != nil {
			fmt.Fprintf(stderr, "ipa: login failed: %v\n", err)

			return exitFail
		}

		if res.AuthCodeRequired {
			fmt.Fprintln(stderr, "ipa: Apple sent a two-factor code; run again with -auth-code <code>")

			return exitFail
		}
	}

	fmt.Fprintf(stdout, "signed in as %s\n", res.Email)

	return exitOK
}

func logoutCmd(args []string, stdout, stderr io.Writer) int {
	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	if err := a.session.Logout(); err != nil {
		fmt.Fprintf(stderr, "ipa: logout: %v\n", err)

		return exitFail
	}

	fmt.Fprintln(stdout, "signed out")

	return exitOK
}

// readPassword prompts on stdout and reads a line from stdin. The web UI is
// the recommended way to sign in; the CLI never hides terminal echo here so it
// stays dependency-free.
func readPassword(prompt ...any) (string, error) {
	fmt.Fprint(os.Stderr, prompt...)

	reader := bufio.NewReader(os.Stdin)

	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}

	return strings.TrimRight(line, "\r\n"), nil
}

// ---- search ----------------------------------------------------------------

func searchCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("search", flag.ContinueOnError)
	fl.SetOutput(stderr)

	limit := fl.Int64("limit", 15, "maximum number of results")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	term := strings.Join(fl.Args(), " ")
	if term == "" {
		fmt.Fprintln(stderr, "ipa: search needs a term")

		return exitUsage
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	apps, err := a.session.FindApps(term, *limit)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}

	for _, app := range apps {
		fmt.Fprintf(stdout, "%d\t%s\t%s\t%s\n", app.ID, app.BundleID, app.Name, app.Version)
	}

	return exitOK
}

// ---- download -------------------------------------------------------------

func versionsCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("versions", flag.ContinueOnError)
	fl.SetOutput(stderr)

	all := fl.Bool("all", false, "resolve display names and dates for every version (slow)")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	ref := strings.Join(fl.Args(), " ")
	if ref == "" {
		fmt.Fprintln(stderr, "ipa: versions needs an app (bundle id or App Store id)")

		return exitUsage
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	parsed := session.ParseAppRef(ref)
	bundleID, appID := parsed.BundleID, parsed.AppID
	if bundleID == "" && appID == "" {
		bundleID = ref
	}

	res, err := a.session.ListVersions(bundleID, appID)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}

	known := make(map[string]session.VersionInfo, len(res.Versions))
	for _, v := range res.Versions {
		known[v.ExternalID] = v
	}

	latestID := ""
	if len(res.VersionIDs) > 0 {
		latestID = res.VersionIDs[0]
	}

	fmt.Fprintf(stdout, "%s (%s): %d versions\n", res.Name, res.BundleID, len(res.VersionIDs))

	for _, id := range res.VersionIDs {
		info, ok := known[id]
		if !ok && *all {
			info, _ = a.session.VersionMetadata(res.BundleID, appID, id)
			ok = info.DisplayVersion != ""
		}

		label := info.DisplayVersion
		if !ok || label == "" {
			label = "?"
		}

		marker := ""
		if id == latestID {
			marker = "  (latest)"
		}

		date := ""
		if !info.ReleaseDate.IsZero() {
			date = "  " + info.ReleaseDate.Format("2006-01-02")
		}

		fmt.Fprintf(stdout, "  %-12s %s%s%s\n", label, id, date, marker)
	}

	if res.Partial && !*all {
		fmt.Fprintln(stdout, "Only the newest versions show a name; pass -all to resolve every one (one Store request each).")
	}

	fmt.Fprintln(stdout, "Download an older build with: ipa download <ref> -version <id>")

	return exitOK
}

func downloadCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("download", flag.ContinueOnError)
	fl.SetOutput(stderr)

	version := fl.String("version", "", "external version ID")
	decr := fl.Bool("decrypt", false, "decrypt after downloading")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	ref := strings.Join(fl.Args(), " ")
	if ref == "" {
		fmt.Fprintln(stderr, "ipa: download needs an app (bundle id or App Store id)")

		return exitUsage
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	parsed := session.ParseAppRef(ref)

	req := decrypt.DownloadRequest{BundleID: parsed.BundleID, AppID: parsed.AppID, VersionID: *version}
	if parsed.IsEmpty() {
		req = decrypt.DownloadRequest{BundleID: ref, VersionID: *version}
	}

	progress := decrypt.Progress{
		Stage: func(s string) { fmt.Fprintf(stdout, "  %s\n", s) },
		Bytes: byteProgress(stdout),
	}

	if *decr {
		res, err := a.service.DownloadAndDecrypt(context.Background(), req, decrypt.DecryptOptions{}, progress)
		if err != nil {
			fmt.Fprintf(stderr, "ipa: %v\n", err)

			return exitFail
		}

		fmt.Fprintf(stdout, "downloaded: %s\ndecrypted: %s (verified: %v)\n", res.Download.Path, res.Decrypt.OutputPath, res.Decrypt.Verify.OK)

		return exitOK
	}

	res, err := a.service.Download(context.Background(), req, progress)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}

	fmt.Fprintf(stdout, "downloaded %s %s: %s (%d bytes)\n", res.BundleID, res.Version, res.Path, res.Size)

	return exitOK
}

// byteProgress renders byte counts at most a few times per second.
func byteProgress(stdout io.Writer) func(cur, total int64) {
	var last time.Time

	return func(cur, total int64) {
		if time.Since(last) < 250*time.Millisecond && cur != total {
			return
		}

		last = time.Now()

		if total > 0 {
			fmt.Fprintf(stdout, "\r  %d%% (%d/%d bytes)", cur*100/total, cur, total)
		} else {
			fmt.Fprintf(stdout, "\r  %d bytes", cur)
		}

		if cur == total {
			fmt.Fprintln(stdout)
		}
	}
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}

	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}

	return true
}

// ---- decrypt -------------------------------------------------------------

func decryptCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fl.SetOutput(stderr)

	skipAppex := fl.Bool("skip-appex", false, "leave app extensions encrypted")
	keepWatch := fl.Bool("keep-watch", false, "keep Watch app content")
	allSlices := fl.Bool("all-slices", false, "decrypt every ARM slice and keep fat binaries")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	if fl.NArg() != 1 {
		fmt.Fprintln(stderr, "ipa: decrypt needs exactly one IPA path")

		return exitUsage
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	src, ok := a.resolveIPAArg(fl.Arg(0))
	if !ok {
		fmt.Fprintf(stderr, "ipa: %s is outside the data directory %s\n", fl.Arg(0), a.layout.Root)

		return exitFail
	}

	res, err := a.service.Decrypt(context.Background(), src, decrypt.DecryptOptions{
		SkipAppex: *skipAppex,
		KeepWatch: *keepWatch,
		AllSlices: *allSlices,
	}, decrypt.Progress{Stage: func(s string) { fmt.Fprintf(stdout, "  %s\n", s) }})
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}

	fmt.Fprintf(stdout, "decrypted %d binaries (%d pages): %s\nverified: %v\n", res.Binaries, res.Pages, res.OutputPath, res.Verify.OK)

	return exitOK
}

// ---- credentials ---------------------------------------------------------

func credentialCmd(args []string, stdout, stderr io.Writer) int {
	sub := ""
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	switch sub {
	case "", "status":
		st := a.session.CredentialStatus()
		fmt.Fprintf(stdout, "account: %s (DSID %s)\nstandard: %v\narcade: %v\n", st.Email, st.DSID, st.Standard, st.Arcade)

		return exitOK
	case "set":
		kind := session.CredentialStandard
		if len(args) >= 2 && (args[0] == "-kind" || args[0] == "--kind") {
			kind = session.CredentialKind(args[1])
			args = args[2:]
		}

		if len(args) != 1 || (kind != session.CredentialStandard && kind != session.CredentialArcade) {
			fmt.Fprintln(stderr, "ipa: credential set [-kind standard|arcade] <32 hex characters | path to 16-byte file>")

			return exitUsage
		}

		cred, err := readCredential(a.layout.Root, args[0])
		if err != nil {
			fmt.Fprintf(stderr, "ipa: %v\n", err)

			return exitFail
		}

		if err := a.session.SaveCredential(kind, cred); err != nil {
			fmt.Fprintf(stderr, "ipa: %v\n", err)

			return exitFail
		}

		fmt.Fprintln(stdout, "credential saved")

		return exitOK
	case "delete", "remove":
		kind := session.CredentialStandard
		if len(args) > 0 {
			kind = session.CredentialKind(args[0])
		}

		if err := a.session.DeleteCredential(kind); err != nil {
			fmt.Fprintf(stderr, "ipa: %v\n", err)

			return exitFail
		}

		fmt.Fprintln(stdout, "credential deleted")

		return exitOK
	default:
		fmt.Fprintln(stderr, "ipa: credential <status|set|delete>")

		return exitUsage
	}
}

// readCredential parses either 32 hex characters or a 16-byte binary file.
// Relative file paths are looked up in the current directory first, then
// under the data directory, so a .bin dropped into data/ or data/credentials/
// can be imported by name.
func readCredential(root, arg string) ([]byte, error) {
	raw := strings.TrimPrefix(strings.TrimPrefix(arg, "0x"), "0X")

	if len(raw) == 32 && isHex(raw) {
		return hex.DecodeString(raw)
	}

	candidates := []string{arg}
	if !filepath.IsAbs(arg) && root != "" {
		candidates = append(candidates, filepath.Join(root, arg), filepath.Join(root, "credentials", arg))
	}

	var lastErr error

	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			lastErr = err

			continue
		}

		if len(data) != 16 {
			return nil, fmt.Errorf("credential file %s must contain exactly 16 bytes, got %d", path, len(data))
		}

		return data, nil
	}

	return nil, fmt.Errorf("not a hex credential and not a readable file: %w", lastErr)
}

func isHex(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}

	return s != ""
}

// ---- update ---------------------------------------------------------------

// updater returns the updater wired to the running build's version.
func updater() *update.Updater {
	return &update.Updater{Current: server.Version}
}

func updateCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("update", flag.ContinueOnError)
	fl.SetOutput(stderr)

	checkOnly := fl.Bool("check", false, "only report whether a newer release exists")
	install := fl.Bool("install", false, "download the newer release and replace this executable")
	force := fl.Bool("force", false, "install even when this build is not older")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	u := updater()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	rel, available, err := u.Check(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}

	status := "up to date"
	if available {
		status = "update available"
	}

	fmt.Fprintf(stdout, "current: %s\nlatest:  %s (%s)\n%s\n", server.Version, rel.Tag, rel.HTMLURL, status)

	if *checkOnly || !available && !*force {
		return exitOK
	}

	if !*install {
		fmt.Fprintf(stdout, "\nRun \"ipa update -install\" to replace this executable.\n")

		return exitOK
	}

	res, err := u.Apply(ctx, *force)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}

	fmt.Fprintf(stdout, "installed %s over %s: %s (%d bytes)\nRestart ipa to use it.\n",
		res.To, res.From, res.Exe, res.Bytes)

	return exitOK
}
