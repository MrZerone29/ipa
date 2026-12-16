# AGENTS.md

Repo-specific notes for future sessions. Keep this current.

## Layout

- `cmd/ipa` - the CLI entry point (`main.go` parses args, `commands.go` implements commands).
- `engine/ipatool` - vendored fork of majd/ipatool (App Store client), separate Go module.
- `engine/ipadecrypt` - vendored fork of londek/ipadecrypt (FairPlay decryptor), separate Go module.
- `internal/engine/session` - shared App Store session: account config, cookie jar,
  file-backed keychain, App Store clients, credential storage.
- `internal/engine/jobs` - background job manager (download/decrypt) with history.
- `internal/engine/decrypt` - thin service on top of the ipadecrypt engine.
- `internal/server` - HTTP server and JSON API.
- `internal/webui` - embedded single-page web UI (`assets/`).
- `internal/portable` - data layout next to the executable and path-safety helpers.
- `internal/fixtures` - builds fake encrypted Mach-O/IPA files for tests.

## Build & test

The Go toolchain here lives at `/tmp/goroot`, which is newer than go.mod's `go` line:

```sh
export PATH=/tmp/goroot/bin:$PATH GOTOOLCHAIN=local GOFLAGS=-mod=mod
go build ./...
go test ./... -count=1
go test ./internal/... ./cmd/... -count=1 -race
```

- Cross-compilation (linux/arm64, darwin/*) fails with `onepassword-sdk-go` unless the
  SDK is v0.4.1 or newer: older versions referenced an undefined symbol when `CGO_ENABLED=0`.
- Both engines are `replace`d in the root go.mod, so root `go mod tidy` also tidies them.

## Conventions

- Portable state: everything lives under the data dir next to the executable
  (`config/`, `cookies/`, `credentials/`, `downloads/`, `decrypted/`, `uploads/`, `exports/`, `logs/jobs/`).
- Credentials are keyed by Apple DSID when signed in, and by the `local` identity when signed out,
  so local IPAs can be decrypted offline.
- Never let `/api/files*`, decrypt or verify touch `config/` or `credentials/`: `inBrowsableDir` is the guard.
- Tests use `internal/fixtures` to produce real encrypted IPAs; the decrypt round trip is verified
  against the original plaintext (the cryptid byte is zeroed by design, so it is excluded from comparison).
