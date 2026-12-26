#!/bin/bash
# Builds the Windows installer on Linux: packaging/windows/build.sh VERSION
# Needs gcc-mingw-w64-x86-64, nsis, curl and unzip.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$1
# The signed driver, with the version and checksum from wireguard-windows.
driver_version=1.1
driver=wireguard-nt-$driver_version.zip
sum=dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace

mkdir -p .deps dist/windows
if [[ ! -f .deps/$driver ]]; then
	curl -fsSL -o .deps/$driver.new https://download.wireguard.com/wireguard-nt/$driver
	mv .deps/$driver.new .deps/$driver
fi
echo "$sum  .deps/$driver" | sha256sum -c
unzip -qjo .deps/$driver wireguard-nt/bin/amd64/wireguard.dll -d dist/windows

x86_64-w64-mingw32-windres -I cmd/dualguard-ui -i cmd/dualguard-ui/resources.rc -O coff -o cmd/dualguard-ui/resources_windows_amd64.syso
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
about=github.com/majes-git/dualguard/internal/about
flags="-s -w -X $about.Version=$version -X $about.driver=$driver_version"
go build -trimpath -ldflags="$flags" -o dist/windows/dualguard.exe ./cmd/dualguard
go build -trimpath -ldflags="$flags -H windowsgui" -o dist/windows/dualguard-ui.exe ./cmd/dualguard-ui
makensis -V2 -INPUTCHARSET UTF8 -DVERSION="$version" packaging/windows/installer.nsi
