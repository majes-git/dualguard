#!/bin/bash
# Puts the firmware for the ESP32-C3 and the program that writes it from the
# browser into a directory: packaging/openwrt/flasher/build.sh DIRECTORY
# The page expects them in luci-static/resources/dualguard-client. FIRMWARE is a
# finished image, otherwise docker builds it. Needs npm.
set -euo pipefail
target=$(realpath -m "$1") firmware=${FIRMWARE:+$(realpath "$FIRMWARE")}
cd "$(dirname "$0")"
mkdir -p "$target"
npm ci --silent
node build.mjs "$target/flasher.js"
if [ -z "$firmware" ]; then
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	firmware=$(DIST=$tmp ../../../firmware/esp32c3/build.sh)
fi
install -m 644 "$firmware" "$target/dualguard-key-esp32c3.bin"
