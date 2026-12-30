#!/bin/bash
# Makes the repository for OpenWrt from the .apk files in DIRECTORY:
# packaging/openwrt/repository.sh DIRECTORY OUTPUT
# APK_SIGNING_KEY is the private key (EC, PEM). apk checks the signature of the index,
# and the index has the checksums of the packages. Needs docker and openssl.
set -euo pipefail
[[ -n ${APK_SIGNING_KEY:-} ]] || { echo "APK_SIGNING_KEY is missing" >&2; exit 1; }
packages=$(realpath "$1") output=$2
repository=$output/x86_64
shopt -s nullglob
files=("$packages"/*.apk)
((${#files[@]})) || { echo "there are no .apk files in $packages" >&2; exit 1; }
mkdir -p "$repository"
cp "${files[@]}" "$repository/"
repository=$(realpath "$repository")

# The name of the key is part of the routers' settings: /etc/apk/keys/dualguard.pem.
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
(umask 077 && printf '%s\n' "$APK_SIGNING_KEY" >"$keys/dualguard.key")
openssl pkey -in "$keys/dualguard.key" -pubout -out "$output/dualguard.pem"

docker run --rm --network none -v "$repository:/repository" -v "$keys:/keys:ro" -v "$(realpath "$output/dualguard.pem"):/etc/apk/keys/dualguard.pem:ro" \
	"${APK_IMAGE:-alpine:3.23}" sh -euc '
	cd /repository
	apk mkndx --allow-untrusted --sign-key /keys/dualguard.key --description DualGuard --output packages.adb *.apk
	apk verify packages.adb
	chown '"$(id -u):$(id -g)"' packages.adb'

# owut looks here for the versions
python3 -I - "$repository" <<'PY'
import json, pathlib, re, sys
root = pathlib.Path(sys.argv[1])
packages = dict(re.fullmatch(r"(.+)-(\d[^-]*-r\d+)", p.stem).groups() for p in sorted(root.glob("*.apk")))
(root / "index.json").write_text(json.dumps({"version": 2, "architecture": "x86_64", "packages": packages}, indent=1) + "\n")
PY
ls -l "$repository"
