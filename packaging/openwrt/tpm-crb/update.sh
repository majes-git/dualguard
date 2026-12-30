#!/bin/bash
# Puts the newest kmod-dualguard-tpm-crb into DIRECTORY for the next state of the repository:
# packaging/openwrt/tpm-crb/update.sh REPOSITORY_URL DIRECTORY [--if-newer]
# It comes from the repository if that has it, since a second build with the same version
# would have another checksum. With --if-newer, DIRECTORY stays empty if there is nothing new.
set -euo pipefail
url=$1 directory=$2 mode=${3:-}
directory=$(realpath -m "$directory")
cd "$(dirname "$0")"
name=kmod-dualguard-tpm-crb
mkdir -p "$directory"
wanted=$(./build.sh --version)
index=$(curl -fsS --retry 3 "$url/index.json") || index=
published=$(python3 -I -c 'import json, sys; print(json.loads(sys.argv[1] or "{}").get("packages", {}).get(sys.argv[2], ""))' "$index" $name)
echo "needed: $wanted, in the repository: ${published:-nothing}"

if [[ $mode == --if-newer ]]; then
	[[ -n $index ]] || { echo "the repository does not exist yet"; exit; }
fi
# A gap in the list of releases must not bring back an older version.
if [[ -n $published && $(printf '%s\n' "$wanted" "$published" | sort -V | tail -n 1) == "$published" ]]; then
	[[ $mode == --if-newer ]] || curl -fsS --retry 3 -o "$directory/$name-$published.apk" "$url/$name-$published.apk"
elif ! DIST=$directory ./build.sh; then
	# A new release of DualGuard does not wait for the driver.
	[[ $mode != --if-newer ]] || exit 1
	echo "::warning::The driver for the TPM could not be built"
	rm -f "$directory/$name"-*.apk
	[[ -z $published ]] || curl -fsS --retry 3 -o "$directory/$name-$published.apk" "$url/$name-$published.apk"
fi
