#!/bin/bash
# Builds packages for OpenWrt on x86_64: packaging/openwrt/build.sh VERSION
# They are for OpenWrt 25.12 and newer. DIST is the output directory. Needs docker, for
# the program apk from Alpine Linux and for the firmware of the ESP32-C3, and npm.
# FIRMWARE is a finished image of the latter.
set -euo pipefail
cd "$(dirname "$0")/../.."
source=$PWD/packaging/openwrt version=$1
dist=$(realpath -m "${DIST:-dist}")
mkdir -p "$dist"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 755 "$tmp"

revision=1
. "$source/pack.sh"

build() { # NAME [LDFLAGS]
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w
		-X github.com/majes-git/dualguard/internal/about.Version=$version ${2:-}" \
		-o "$tmp/$1/usr/bin/$1" ./cmd/"$1"
}

# rpcd reads its plugins and rights only when it starts. After SIGHUP it starts anew and
# keeps the sessions, so nobody has to log in to LuCI again.
pack_luci() { # NAME DEPENDS DESCRIPTION
	pack "$1" noarch "$2 luci-base rpcd-mod-ucode ucode-mod-fs ucode-mod-uci" "$3" \
		"rm -f /tmp/luci-indexcache*; rm -rf /tmp/luci-modulecache; [ -n \"\$root\" ] || killall -HUP rpcd 2>/dev/null || true" \
		"rm -f /tmp/luci-indexcache*; [ -n \"\$root\" ] || (sleep 2; killall -HUP rpcd) >/dev/null 2>&1 &"
}

pack_german() { # APP PO SOURCES
	local name=luci-i18n-$1-de
	mkdir -p "$tmp/$name"/{usr/lib/lua/luci/i18n,etc/uci-defaults}
	go run ./packaging/openwrt/lmo "$2" "$tmp/$name/usr/lib/lua/luci/i18n/$1.de.lmo" \
		$(find "$3" -name '*.js' -o -path '*/menu.d/*.json')
	cat >"$tmp/$name/etc/uci-defaults/$name" <<-'DEFAULTS'
		#!/bin/sh
		uci -q get luci.languages.de >/dev/null || { uci set luci.languages.de='Deutsch (German)'; uci commit luci; }
		exit 0
	DEFAULTS
	pack "$name" noarch "luci-app-$1" "German translation of luci-app-$1"
}

# OpenWrt restarts a service only for changes to settings that it has seen before.
notice_settings='[ -n "$root" ] || /sbin/reload_config'
reload_firewall="/etc/init.d/firewall reload >/dev/null 2>&1"
remove_firewall() { # SECTIONS
	echo "for s in $*; do uci -q delete firewall.\$s; done; uci commit firewall; $reload_firewall"
}

name=dualguard-server
mkdir "$tmp/$name"
cp -r "$source/server/." "$tmp/$name/"
build $name "-X main.defaultState=/etc/dualguard/state -X main.defaultRun=/var/run"
pack $name x86_64 "libc kmod-wireguard ca-bundle firewall4" "WireGuard VPN server with TOTP login and ML-KEM keys" \
	"/etc/init.d/firewall enabled && $reload_firewall; $notice_settings" "$(remove_firewall dualguard dualguard_lan dualguard_wan)"

name=luci-app-dualguard
mkdir "$tmp/$name"
cp -r "$source/luci/." "$tmp/$name/"
pack_luci $name dualguard-server "LuCI pages for the DualGuard VPN server"
pack_german dualguard "$source/po/de.po" "$source/luci"

name=dualguard
mkdir "$tmp/$name"
cp -r "$source/client/." "$tmp/$name/"
build $name
pack $name x86_64 "libc kmod-wireguard kmod-usb-acm ca-bundle firewall4" "WireGuard VPN client with TOTP or hardware keys and ML-KEM keys" \
	"/etc/init.d/firewall enabled && $reload_firewall; $notice_settings" "$(remove_firewall dgclient dgclient_lan)"

name=luci-app-dualguard-client
mkdir "$tmp/$name"
cp -r "$source/luci-client/." "$tmp/$name/"
rm -f "$tmp/$name/.gitignore"
# the firmware for the ESP32-C3 and the program that writes it from the browser
"$source/flasher/build.sh" "$tmp/$name/www/luci-static/resources/dualguard-client"
pack_luci $name dualguard "LuCI pages for the DualGuard VPN client"
pack_german dualguard-client "$source/po/client-de.po" "$source/luci-client"

# The pages of LuCI are in the same package: without LuCI, they are only unused files.
name=dualguard-updates
mkdir "$tmp/$name"
cp -r "$source/updates/." "$tmp/$name/"
mkdir -p "$tmp/$name/usr/lib/lua/luci/i18n"
go run ./packaging/openwrt/lmo "$source/po/updates-de.po" "$tmp/$name/usr/lib/lua/luci/i18n/dualguard-updates.de.lmo" \
	$(find "$source/updates" -name '*.js' -o -path '*/menu.d/*.json')
pack $name noarch "ca-bundle" "Updates for DualGuard, also after an upgrade of OpenWrt" \
	"rm -f /tmp/luci-indexcache*; rm -rf /tmp/luci-modulecache; [ -n \"\$root\" ] || killall -HUP rpcd 2>/dev/null || true" \
	"rm -f /tmp/luci-indexcache*; [ -n \"\$root\" ] || (sleep 2; killall -HUP rpcd) >/dev/null 2>&1 &"
