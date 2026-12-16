# ipa

App Store downloader and FairPlay decryptor for iOS IPA files, with a full web UI.
One binary, one portable data directory: config, cookies, credentials and downloads
all live in a `data` folder next to the executable, so the whole tool travels as one folder.

`ipa` merges two engines into a single tool:

- [ipatool](https://github.com/majd/ipatool) (`engine/ipatool`) - Apple ID sign-in and App Store search/download.
- [ipadecrypt](https://github.com/londek/ipadecrypt) (`engine/ipadecrypt`) - FairPlay decryption of encrypted Mach-O binaries inside IPAs.

## Features

- Sign in with an Apple ID, including two-factor codes, over the web UI.
- Search the App Store, list an app's versions, and download IPA files.
- Decrypt IPAs you already have (downloaded from the store or copied from a phone).
- Upload an IPA from your phone or computer through the browser.
- Verify a decrypted IPA against its source: per-binary scan and comparison.
- Multiple credential slots (standard and Apple Arcade), stored next to the executable.
- Everything is driven from the web page; the CLI is there for scripting.

## Quick start

Build (Go 1.26+):

```sh
go build -o ipa ./cmd/ipa
```

or use the platform script:

- Linux: `scripts/build-linux.sh` (installs Go with apt when it is missing)
- Windows: `scripts/build-win.bat` (installs Go with winget when it is missing)

Run the web UI:

```sh
./ipa serve                            # http://127.0.0.1:8080 (no browser is opened)
./ipa serve -open                      # also open it in your browser
./ipa serve -addr 0.0.0.0:9000          # share it on your LAN (token is generated)
```

The first run creates `data/` next to the executable. Put the tool in any folder you like
(including a USB stick) and the whole state goes with it.

## CLI

```
ipa serve [-addr host:port] [-token secret] [-open]
ipa login [-email you@example.com] [-password ...] [-code 2FA]
ipa logout
ipa search <term>
ipa versions <bundle id | app id> [-all]
ipa download <bundle id | app id> [-version id]
ipa decrypt <file.ipa> [-out out.ipa] [-all-slices] [-skip-appex]
ipa verify <out.ipa> [-source file.ipa]
ipa credential set [-kind standard|arcade] <32 hex | cred.bin | path/to/cred.bin>
ipa credential status|delete [-arcade]
ipa version
```

Every command accepts `-data <dir>` to use a different data directory, and honours
the `IPA_DATA_DIR` environment variable.

## Web UI

`ipa serve` hosts a single-page app:

- **Store** - search the App Store, pick an app, choose a version, download it.
- **Library** - browse downloads, decrypted output, uploads and exports; upload, download, delete.
- **Jobs** - live progress for downloads and decryptions, with logs.
- **Settings** - account status, FairPlay credentials, data directory.

The API it uses is plain JSON under `/api` (see `internal/server/web.go`). When `-token`
is set, requests need `X-IPA-Token` (or `?token=`).

## Decryption

Decryption needs a 16-byte FairPlay credential for the Apple ID that bought the app.
Paste it in Settings as 32 hex characters, pick a 16-byte `.bin` file there, or
run `ipa credential set cred.bin`. Relative `.bin` names are looked up in the
current directory, then under `data/` and `data/credentials/`, so a file dropped
next to the executable imports by name. The Arcade credential is optional and
only needed for Apple Arcade apps.

The decryptor finds every encrypted Mach-O in the IPA, decrypts each one page by page
with AES, zeroes the encryption info, and rewrites the IPA. `ipa verify` compares the
result against the original file to prove the round trip.

## Where things live

All state is under the data directory (next to the executable by default):

```
data/
  config/config.json   Apple account + settings
  cookies/             persistent HTTP cookie jar
  credentials/         encrypted keychain + FairPlay credentials
  downloads/           IPAs downloaded from the App Store
  decrypted/           decrypted output
  uploads/             IPAs uploaded from a phone
  exports/             anything you export
  logs/jobs/           job history
```

## Legal

Download only apps you own or that are otherwise legally available to you, and use
the decryption only where you have the right to. See `LICENSE` (Apache-2.0).
