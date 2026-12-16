#!/usr/bin/env bash
# Build ipa on Linux. Installs Go with apt when it is missing.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v go >/dev/null 2>&1; then
    echo "Go not found, installing it with apt..."
    SUDO=""
    if [ "$(id -u)" -ne 0 ]; then
        SUDO="sudo"
    fi

    $SUDO apt-get update
    $SUDO apt-get install -y golang-go
fi

if ! command -v go >/dev/null 2>&1; then
    echo "Go is still not on PATH. Install it from https://go.dev/dl/ and rerun." >&2
    exit 1
fi

go version

VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo dev)
mkdir -p dist

echo "Building dist/ipa ($VERSION)..."
CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/MrZerone29/ipa/internal/server.Version=$VERSION" \
    -o dist/ipa ./cmd/ipa

echo "Done: dist/ipa"
echo "Run it with: ./dist/ipa serve"
