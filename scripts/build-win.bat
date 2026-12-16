@echo off
rem Build ipa.exe on Windows. Installs Go with winget when it is missing.
setlocal

cd /d "%~dp0.."

where go >nul 2>nul
if errorlevel 1 (
    echo Go not found, installing it with winget...
    winget install --id GoLang.Go --exact --accept-source-agreements --accept-package-agreements
    if errorlevel 1 (
        echo winget install failed. Install Go from https://go.dev/dl/ and rerun this script.
        exit /b 1
    )

    rem winget updates the machine PATH, which this shell has not reloaded.
    set "PATH=%PATH%;%ProgramFiles%\Go\bin;%LOCALAPPDATA%\Programs\Go\bin"
)

where go >nul 2>nul
if errorlevel 1 (
    echo Go is still not on PATH. Open a new terminal and rerun this script.
    exit /b 1
)

go version

if not exist dist mkdir dist

set VERSION=dev
for /f "delims=" %%v in ('git describe --tags --always --dirty 2^>nul') do set VERSION=%%v

echo Building dist\ipa.exe (%VERSION%)...
set CGO_ENABLED=0
go build -trimpath -ldflags "-s -w -X github.com/MrZerone29/ipa/internal/server.Version=%VERSION%" -o dist\ipa.exe .\cmd\ipa
if errorlevel 1 exit /b 1

echo Done: dist\ipa.exe
echo Run it with: dist\ipa.exe serve
