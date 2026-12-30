#!/bin/bash
# Builds the firmware for the ESP32-C3: firmware/esp32c3/build.sh
# The image goes to DIST (default: dist) and is written to address 0 of the
# chip. QEMU=1 builds the variant for the emulator. Needs docker.
set -euo pipefail
cd "$(dirname "$0")"
version=$(cat version.txt)
name=dualguard-key-esp32c3-$version defaults=sdkconfig.defaults build=build
if [ -n "${QEMU:-}" ]; then
	name+=-qemu defaults+=";sdkconfig.qemu" build=build-qemu
fi
dist=$(realpath -m "${DIST:-../../dist}")
mkdir -p "$dist"
docker run --rm -v "$PWD:/firmware" -w /firmware "${IDF_IMAGE:-espressif/idf:v5.5.7}" bash -c '
	set -e
	idf.py -B "$1" -D SDKCONFIG="$1/sdkconfig" -D SDKCONFIG_DEFAULTS="$2" build >"$1.log" 2>&1 || { cat "$1.log" >&2; exit 1; }
	(cd "$1" && python -m esptool --chip esp32c3 merge_bin -o merged.bin @flash_args >/dev/null)
	chown -R "$3" "$1" "$1.log"' - "$build" "$defaults" "$(id -u):$(id -g)" >/dev/null # the image greets
cp "$build/merged.bin" "$dist/$name.bin"
echo "$dist/$name.bin"
