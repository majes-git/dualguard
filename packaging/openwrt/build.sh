#!/bin/bash
# Builds packages for OpenWrt on x86_64: packaging/openwrt/build.sh VERSION
# They are .apk for OpenWrt 25.12 and newer, and .ipk for 24.10. DIST is the
# output directory. Needs docker, for the program apk from Alpine Linux.
set -euo pipefail
cd "$(dirname "$0")/../.."
source=$PWD/packaging/openwrt version=$1
dist=$(realpath -m "${DIST:-dist}")
mkdir -p "$dist"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 755 "$tmp"

# The same scripts as in packages from OpenWrt. They run uci-defaults and init
# scripts, which they find in the list of files.
script() { # PACKAGE UPGRADE FUNCTION [COMMANDS]
	cat <<-SCRIPT
		#!/bin/sh
		[ "\${IPKG_NO_SCRIPT}" = "1" ] && exit 0
		[ -s "\${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
		. "\${IPKG_INSTROOT}/lib/functions.sh"
		export root="\${IPKG_INSTROOT}"
		export pkgname="$1"
		$2
		$3
		${4:-}
	SCRIPT
}

pack() { # NAME ARCH DEPENDS DESCRIPTION [AFTER_INSTALL] [AFTER_REMOVE]
	local name=$1 arch=$2 depends=$3 description=$4 root=$tmp/$1 work=$tmp/$1.work
	mkdir -p "$work/control"
	find "$root" -type d -exec chmod 755 {} +
	local size
	size=$(du -sb "$root" | cut -f1)

	# ipk
	cat >"$work/control/control" <<-CONTROL
		Package: $name
		Version: $version-r1
		Depends: ${depends// /, }
		License: MIT
		Section: net
		URL: https://github.com/majes-git/dualguard
		Maintainer: majes-git <majes-git@users.noreply.github.com>
		Architecture: ${arch/noarch/all}
		Installed-Size: $size
		Description: $description
	CONTROL
	script "$name" "" 'default_postinst $0 $@' "${5:-}" >"$work/control/postinst"
	script "$name" "" 'default_prerm $0 $@' "${6:+[ \"\$PKG_UPGRADE\" = 1 ] && exit 0$'\n'$6}" >"$work/control/prerm"
	chmod 755 "$work"/control/{postinst,prerm}
	echo 2.0 >"$work/debian-binary"
	local tar=(tar --numeric-owner --owner=0 --group=0 --sort=name --format=gnu)
	"${tar[@]}" -C "$work/control" -czf "$work/control.tar.gz" .
	"${tar[@]}" -C "$root" -czf "$work/data.tar.gz" .
	"${tar[@]}" -C "$work" -czf "$dist/${name}_$version-r1_${arch/noarch/all}.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz

	# apk
	mkdir -p "$root/lib/apk/packages"
	(cd "$root" && find . -type f -o -type l | sed 's/^\.//' | sort) >"$work/list"
	mv "$work/list" "$root/lib/apk/packages/$name.list"
	script "$name" "" default_postinst "${5:-}" >"$work/post-install"
	script "$name" "export PKG_UPGRADE=1" default_postinst "${5:-}" >"$work/post-upgrade"
	script "$name" "" default_prerm "${6:-}" >"$work/pre-deinstall"
	docker run --rm -v "$tmp:$tmp" -v "$dist:$dist" "${APK_IMAGE:-alpine:3.23}" sh -c '
		root=$1 output=$2; shift 2
		chown -R 0:0 "$root" && apk mkpkg --files "$root" --output "$output" "$@" && chown '"$(id -u):$(id -g)"' "$output" && chown -R '"$(id -u):$(id -g)"' "$root"' - \
		"$root" "$dist/$name-$version-r1.apk" \
		--info "name:$name" --info "version:$version-r1" --info "arch:$arch" --info "depends:$depends" \
		--info "description:$description" --info "license:MIT" --info "origin:dualguard" \
		--info "url:https://github.com/majes-git/dualguard" --info "maintainer:majes-git <majes-git@users.noreply.github.com>" \
		--script "post-install:$work/post-install" --script "post-upgrade:$work/post-upgrade" --script "pre-deinstall:$work/pre-deinstall"
}

name=dualguard-server
mkdir "$tmp/$name"
cp -r "$source/server/." "$tmp/$name/"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w
	-X github.com/majes-git/dualguard/internal/about.Version=$version
	-X main.defaultState=/etc/dualguard/state -X main.defaultRun=/var/run" \
	-o "$tmp/$name/usr/bin/$name" ./cmd/$name
pack $name x86_64 "libc kmod-wireguard ca-bundle firewall4" "WireGuard VPN server with TOTP login and ML-KEM keys" \
	"/etc/init.d/firewall enabled && /etc/init.d/firewall reload >/dev/null 2>&1" \
	"for s in dualguard dualguard_lan dualguard_wan; do uci -q delete firewall.\$s; done; uci commit firewall; /etc/init.d/firewall reload >/dev/null 2>&1"

name=luci-app-dualguard
mkdir "$tmp/$name"
cp -r "$source/luci/." "$tmp/$name/"
# rpcd reads its plugins and rights only when it starts
pack $name noarch "dualguard-server luci-base rpcd-mod-ucode ucode-mod-fs ucode-mod-uci" "LuCI page for the DualGuard VPN server" \
	"rm -f /tmp/luci-indexcache*; rm -rf /tmp/luci-modulecache; [ -n \"\$root\" ] || /etc/init.d/rpcd restart" \
	"rm -f /tmp/luci-indexcache*; [ -n \"\$root\" ] || (sleep 2; /etc/init.d/rpcd restart) >/dev/null 2>&1 &"

name=luci-i18n-dualguard-de
mkdir -p "$tmp/$name"/{usr/lib/lua/luci/i18n,etc/uci-defaults}
go run ./packaging/openwrt/lmo "$source/po/de.po" "$tmp/$name/usr/lib/lua/luci/i18n/dualguard.de.lmo" \
	$(find "$source/luci" -name '*.js' -o -path '*/menu.d/*.json')
cat >"$tmp/$name/etc/uci-defaults/luci-i18n-dualguard-de" <<-'DEFAULTS'
	#!/bin/sh
	uci -q get luci.languages.de >/dev/null || { uci set luci.languages.de='Deutsch (German)'; uci commit luci; }
	exit 0
DEFAULTS
pack $name noarch luci-app-dualguard "German translation of luci-app-dualguard"
