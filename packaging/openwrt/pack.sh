# For the scripts that build packages. They set version, revision, dist and tmp, and
# put the files of each package into $tmp/NAME.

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
	mkdir -p "$work"
	find "$root" -type d -exec chmod 755 {} +

	mkdir -p "$root/lib/apk/packages"
	(cd "$root" && find . -type f -o -type l | sed 's/^\.//' | sort) >"$work/list"
	mv "$work/list" "$root/lib/apk/packages/$name.list"
	script "$name" "" default_postinst "${5:-}" >"$work/post-install"
	script "$name" "export PKG_UPGRADE=1" default_postinst "${5:-}" >"$work/post-upgrade"
	script "$name" "" default_prerm "${6:-}" >"$work/pre-deinstall"
	docker run --rm -v "$tmp:$tmp" -v "$dist:$dist" "${APK_IMAGE:-alpine:3.23}" sh -c '
		root=$1 output=$2; shift 2
		chown -R 0:0 "$root" && apk mkpkg --files "$root" --output "$output" "$@" && chown '"$(id -u):$(id -g)"' "$output" && chown -R '"$(id -u):$(id -g)"' "$root"' - \
		"$root" "$dist/$name-$version-r$revision.apk" \
		--info "name:$name" --info "version:$version-r$revision" --info "arch:$arch" --info "depends:$depends" \
		--info "description:$description" --info "license:${license:-MIT}" --info "origin:dualguard" \
		--info "url:https://github.com/majes-git/dualguard" --info "maintainer:majes-git <majes-git@users.noreply.github.com>" \
		--script "post-install:$work/post-install" --script "post-upgrade:$work/post-upgrade" --script "pre-deinstall:$work/pre-deinstall"
}
