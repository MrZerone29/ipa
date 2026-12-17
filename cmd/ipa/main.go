// Command ipa is the single binary: it serves the web UI and can also run the
// same operations from a terminal.
//
//	ipa                 serve the web UI on 127.0.0.1:8080 and open it
//	ipa serve [flags]   serve only
//	ipa login           sign in to the App Store
//	ipa search <term>   search the App Store
//	ipa download <ref>  download an app's IPA (ref: bundle id or numeric id)
//	ipa decrypt <ipa>   decrypt a local IPA
//	ipa version         print the version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MrZerone29/ipa/internal/engine/decrypt"
	"github.com/MrZerone29/ipa/internal/engine/jobs"
	"github.com/MrZerone29/ipa/internal/engine/session"
	"github.com/MrZerone29/ipa/internal/portable"
	"github.com/MrZerone29/ipa/internal/server"
	"github.com/MrZerone29/ipa/internal/update"
	"github.com/MrZerone29/ipa/internal/webui"
)

// Exit codes.
const (
	exitOK    = 0
	exitUsage = 2
	exitFail  = 1
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	// -debug can be given anywhere on the line; it turns on the engine's
	// verbose diagnostics on stderr.
	args = stripDebugFlag(args)

	cmd := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}

	switch cmd {
	case "", "serve", "web":
		return serveCmd(args, stdout, stderr)
	case "login":
		return loginCmd(args, stdout, stderr)
	case "logout":
		return logoutCmd(args, stdout, stderr)
	case "search":
		return searchCmd(args, stdout, stderr)
	case "versions":
		return versionsCmd(args, stdout, stderr)
	case "download":
		return downloadCmd(args, stdout, stderr)
	case "decrypt":
		return decryptCmd(args, stdout, stderr)
	case "credential", "cred":
		return credentialCmd(args, stdout, stderr)
	case "update":
		return updateCmd(args, stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "ipa %s (data dir %s)\n", server.Version, mustResolve())
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "ipa: unknown command %q\n\n", cmd)
		usage(stderr)

		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `ipa - App Store downloader and FairPlay decryptor with a web UI

usage:
  ipa [serve] [flags]     start the web UI (default command)
  ipa login              sign in to the App Store (2FA supported)
  ipa logout             sign out and revoke the session
  ipa search <term>      search the App Store
  ipa versions <ref>     list every published version of an app
  ipa download <ref>     download an app (bundle id, App Store id or name)
  ipa decrypt <ipa>      decrypt a local IPA
  ipa credential set <32 hex | file>
  ipa credential status
  ipa update             check GitHub for a newer release
  ipa update -install    download it and replace this executable
  ipa version

All state (config, cookies, credentials, downloads, decrypted IPAs) lives in
the "data" directory next to the executable, or in $IPA_DATA_DIR if set.

Add -debug anywhere on the line (e.g. "ipa -debug download 123") for verbose
engine diagnostics on stderr. Job logs are always mirrored to the console as
they happen.

serve flags:
  -addr 127.0.0.1:8080   listen address (use 0.0.0.0:8080 for LAN / phone access)
  -token string         require this token for API calls (auto-generated for non-local bindings)
  -open                 open the UI in a browser (off by default)
  -auto-update          check for a newer release on start and install it
`)
}

// mustResolve returns the data dir for display, tolerating failure.
func mustResolve() string {
	root, err := portable.Resolve()
	if err != nil {
		return "?"
	}

	return root
}

// app wires the data directory, session, service and jobs together.
type app struct {
	layout  portable.Layout
	session *session.Session
	service *decrypt.Service
	jobs    *jobs.Manager
}

// resolveIPAArg maps an IPA argument to an absolute path inside the data
// directory. A relative path is first read as data-root relative (the web
// UI's convention, e.g. "downloads/app.ipa"); when that file does not exist
// the same path is tried against the current directory, so shell paths like
// "data/downloads/app.ipa" also work.
func (a *app) resolveIPAArg(arg string) (string, bool) {
	if filepath.IsAbs(arg) {
		return a.layout.ResolveUserPath(arg)
	}

	if path, ok := a.layout.ResolveUserPath(arg); ok {
		if _, err := os.Stat(path); err == nil {
			return path, true
		}
	}

	abs, err := filepath.Abs(arg)
	if err != nil {
		return "", false
	}

	return abs, a.layout.Inside(abs)
}

func openApp(stderr io.Writer) (*app, error) {
	layout, err := portable.Prepare()
	if err != nil {
		return nil, err
	}

	sess, err := session.Open(layout)
	if err != nil {
		return nil, err
	}

	jobsDir := filepath.Join(layout.Logs, "jobs")

	mgr, err := jobs.NewManager(jobsDir, 100)
	if err != nil {
		return nil, err
	}

	// The console shows the same job log the web UI does, in real time.
	mgr.SetMirror(stderr)

	return &app{
		layout:  layout,
		session: sess,
		service: decrypt.New(sess, layout),
		jobs:    mgr,
	}, nil
}

func (a *app) close() {
	if a.jobs != nil {
		a.jobs.Close()
	}
}

// ---- serve ---------------------------------------------------------------

func serveCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("serve", flag.ContinueOnError)
	fl.SetOutput(stderr)

	addr := fl.String("addr", "127.0.0.1:8080", "listen address")
	token := fl.String("token", "", "API token (required for non-local bindings; generated if empty)")
	openBrowser := fl.Bool("open", false, "open the UI in a browser")
	autoUpdate := fl.Bool("auto-update", false, "check for a newer release on start and install it")

	if err := fl.Parse(args); err != nil {
		return exitUsage
	}

	a, err := openApp(stderr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: %v\n", err)

		return exitFail
	}
	defer a.close()

	// Everything the server prints also goes to logs/server.log, so a run can
	// be inspected after the fact.
	if f, ferr := os.OpenFile(filepath.Join(a.layout.Logs, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); ferr == nil {
		defer f.Close()

		stderr = io.MultiWriter(stderr, f)
	}

	webFS, err := webui.FS()
	if err != nil {
		fmt.Fprintf(stderr, "ipa: web UI: %v\n", err)

		return exitFail
	}

	// A Windows update leaves "<exe>.old" behind while the old binary runs, so
	// clear it on the next start.
	if exe, err := os.Executable(); err == nil {
		update.CleanupStale(exe)
	}

	if *autoUpdate {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()

			res, err := updater().Apply(ctx, false)
			if err != nil {
				fmt.Fprintf(stderr, "auto-update: %v\n", err)

				return
			}

			fmt.Fprintf(stderr, "auto-update: installed %s over %s at %s; restart to use it\n", res.To, res.From, res.Exe)
		}()
	}

	t := *token
	if isPublicAddr(*addr) && t == "" {
		generated, err := randomToken()
		if err != nil {
			fmt.Fprintf(stderr, "ipa: token: %v\n", err)

			return exitFail
		}

		t = generated
		fmt.Fprintf(stdout, "Access token (required for remote callers): %s\n", t)
	}

	srv := server.New(server.Options{
		Layout:  a.layout,
		Session: a.session,
		Service: a.service,
		Jobs:    a.jobs,
		WebFS:   webFS,
		Token:   t,
		Logger:  log.New(stderr, "", log.LstdFlags),
	})

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(stderr, "ipa: listen: %v\n", err)

		return exitFail
	}

	url := "http://" + displayAddr(ln.Addr().String()) + "/"
	if t != "" {
		url += "?token=" + t
	}

	fmt.Fprintf(stdout, "ipa %s listening on %s\n", server.Version, url)
	fmt.Fprintf(stdout, "data directory: %s\n", a.layout.Root)

	if *openBrowser {
		openURL(url)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() { errCh <- httpServer.Serve(ln) }()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "ipa: serve: %v\n", err)

			return exitFail
		}
	case <-ctx.Done():
		fmt.Fprintln(stdout, "shutting down…")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		_ = httpServer.Shutdown(shutdownCtx)
	}

	return exitOK
}

// isPublicAddr reports whether addr binds beyond the loopback interface.
func isPublicAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return true
	}

	if host == "" {
		return true
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return host != "localhost"
	}

	return !ip.IsLoopback()
}

// displayAddr rewrites a wildcard listen address to something clickable.
func displayAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}

	if host == "" || host == "::" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}

	return net.JoinHostPort(host, port)
}

// stripDebugFlag removes -debug / --debug from args and turns on the engine's
// verbose diagnostics (IPADECRYPT_DEBUG) for the rest of the process.
func stripDebugFlag(args []string) []string {
	out := args[:0]

	for _, arg := range args {
		switch arg {
		case "-debug", "--debug":
			os.Setenv("IPADECRYPT_DEBUG", "1")
		default:
			out = append(out, arg)
		}
	}

	return out
}
