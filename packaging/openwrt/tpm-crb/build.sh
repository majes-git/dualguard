#!/bin/bash
# Builds kmod-dualguard-tpm-crb, the driver of Linux for a TPM 2.0 with the interface CRB,
# which OpenWrt leaves out: packaging/openwrt/tpm-crb/build.sh [--version]
# One package has the driver for the kernel of every release of OpenWrt 25.12, so it also
# fits after an upgrade. Its version is the newest of them, and --version only prints that.
# RELEASES are other releases, for example "25.12.6". DIST is the output directory. Needs
# docker, for the SDK of OpenWrt.
set -euo pipefail
cd "$(dirname "$0")/../../.."
revision=1 # higher for changes that are not from a new release of OpenWrt
releases=${RELEASES:-$(curl -fsS --retry 3 'https://hub.docker.com/v2/repositories/openwrt/sdk/tags?name=x86-64-25.12.&page_size=100' |
	python3 -I -c 'import json, re, sys
print(*sorted((m[1] for t in json.load(sys.stdin)["results"] if (m := re.fullmatch(r"x86-64-(25\.12\.\d+)", t["name"]))), key=lambda v: int(v.split(".")[2])))')}
[[ -n $releases ]] || { echo "no release of OpenWrt found" >&2; exit 1; }
version=${releases##* }
if [[ ${1:-} == --version ]]; then echo "$version-r$revision"; exit; fi

dist=$(realpath -m "${DIST:-dist}")
mkdir -p "$dist"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 755 "$tmp"
. packaging/openwrt/pack.sh

name=kmod-dualguard-tpm-crb
mkdir -p "$tmp/$name/etc/modules.d"
echo tpm_crb >"$tmp/$name/etc/modules.d/21-dualguard-tpm-crb"
for release in $releases; do
	image=openwrt/sdk:x86-64-$release
	docker image inspect "$image" >/dev/null 2>&1 || { docker pull -q "$image" >/dev/null; pulled=1; }
	kernel=$(docker run --rm --entrypoint sh "$image" -c 'cd build_dir/target-*/linux-*/linux-*/ && pwd | sed "s/.*linux-//"')
	module=$tmp/$name/lib/modules/$kernel/tpm_crb.ko
	if [[ ! -e $module ]]; then
		mkdir -p "$tmp/source-$kernel" "${module%/*}"
		for file in tpm_crb.c tpm.h; do
			curl -fsS --retry 3 -o "$tmp/source-$kernel/$file" "https://raw.githubusercontent.com/gregkh/linux/v$kernel/drivers/char/tpm/$file"
		done
		docker run --rm --network none --user root -v "$tmp/source-$kernel:/source:ro" --entrypoint sh "$image" -euc '
			linux=$(echo "$PWD"/build_dir/target-*/linux-*/linux-*/)
			export PATH=$(echo "$PWD"/staging_dir/toolchain-*/bin):$PATH STAGING_DIR=$PWD/staging_dir
			mkdir /tmp/module
			cp /source/* /tmp/module/
			echo "obj-m := tpm_crb.o" >/tmp/module/Makefile
			make -C "$linux" M=/tmp/module ARCH=x86 CROSS_COMPILE=x86_64-openwrt-linux-musl- KBUILD_MODPOST_WARN= modules >&2
			x86_64-openwrt-linux-musl-strip --strip-debug /tmp/module/tpm_crb.ko
			cat /tmp/module/tpm_crb.ko' >"$module"
	fi
	echo "OpenWrt $release: kernel $kernel"
	# they are large
	[[ -z ${pulled:-} ]] || docker rmi -f "$image" >/dev/null
	pulled=
done

# The other packages must also come back if this one does not know the kernel yet.
license=GPL-2.0-only
pack $name x86_64 "libc kmod-tpm" "Driver for a TPM 2.0 with the interface CRB, for OpenWrt 25.12" \
	'[ -n "$root" ] || [ -e "/lib/modules/$(uname -r)/tpm_crb.ko" ] || logger -s -t dualguard -p daemon.warn "kmod-dualguard-tpm-crb has no driver for kernel $(uname -r) yet, a newer version is needed"'
