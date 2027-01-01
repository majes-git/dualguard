#!/bin/bash
# Builds packages for Linux: packaging/linux/build.sh VERSION ARCH
# DIST is the output directory. Needs dpkg-deb and rpmbuild.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$1 arch=$2
case $arch in
amd64) rpm_arch=x86_64 ;;
arm64) rpm_arch=aarch64 ;;
esac
dist=${DIST:-dist}
mkdir -p "$dist"
description="WireGuard VPN with TOTP login and ML-KEM keys"
export CGO_ENABLED=0 GOOS=linux GOARCH=$arch
for name in dualguard dualguard-server; do
	root=$(mktemp -d)
	firewall=nftables # the client uses nft, the server also has iptables in its template
	if [[ $name == dualguard-server ]]; then firewall="iptables, nftables"; fi
	chmod 755 "$root"
	go build -trimpath -ldflags="-s -w -X github.com/majes-git/dualguard/internal/about.Version=$version" -o "$root/usr/bin/$name" ./cmd/$name
	install -Dm644 packaging/linux/$name.service "$root/lib/systemd/system/$name.service"
	if [[ $name == dualguard-server ]]; then
		install -m644 -t "$root/lib/systemd/system" packaging/linux/dualguard-server-sync.{service,timer}
	fi
	tar -C "$root" --owner=0 --group=0 -czf "$dist/${name}_${version}_linux_$arch.tar.gz" .
	install -d "$root/DEBIAN"
	cat >"$root/DEBIAN/control" <<-CONTROL
		Package: $name
		Version: $version
		Architecture: $arch
		Maintainer: majes-git <majes-git@users.noreply.github.com>
		Depends: iproute2
		Recommends: $firewall, systemd-timesyncd | time-daemon
		Section: net
		Priority: optional
		Description: $description
	CONTROL
	cat >"$root/DEBIAN/postinst" <<-POSTINST
		#!/bin/sh
		set -e
		if [ -d /run/systemd/system ]; then
			systemctl daemon-reload
			if [ -n "\$2" ]; then
				# a stopped service stays stopped, for example on a standby server
				systemctl try-restart $name
			else
				systemctl enable $name
				systemctl restart $name
			fi
		fi
	POSTINST
	cat >"$root/DEBIAN/prerm" <<-PRERM
		#!/bin/sh
		if [ "\$1" = remove ] && [ -d /run/systemd/system ]; then
			systemctl disable --now $name || true
		fi
	PRERM
	chmod 755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"
	dpkg-deb --build --root-owner-group "$root" "$dist/${name}_${version}_$arch.deb"
	rm -rf "$root/DEBIAN"

	mkdir "$root/usr/lib" && mv "$root/lib/systemd" "$root/usr/lib/" && rmdir "$root/lib"
	top=$(mktemp -d)
	module=
	if [ $name = dualguard-server ]; then
		# The kernels of EL9 provide kmod(wireguard.ko). kmod-wireguard, which is
		# used on Session Smart Routers, provides only its own name.
		module="Requires: (kmod-wireguard or kmod(wireguard.ko))"
	fi
	# Unlike deb packages, rpm packages do not start services by themselves.
	# gzip and the old kind of scripts also work on EL7.
	cat >"$top/$name.spec" <<-SPEC
		%global debug_package %{nil}
		%global __os_install_post %{nil}
		%global _build_id_links none
		%global _binary_payload w9.gzdio
		Name: $name
		Version: $version
		Release: 1
		Summary: $description
		License: MIT
		URL: https://github.com/majes-git/dualguard
		Requires: iproute
		Recommends: $firewall
		$module
		AutoReqProv: no
		%description
		$description.
		%install
		cp -a $root/. %{buildroot}/
		%files
		%attr(755, root, root) /usr/bin/$name
		%attr(644, root, root) /usr/lib/systemd/system/*
		%post
		if [ -d /run/systemd/system ]; then
			systemctl daemon-reload
			# a stopped service stays stopped
			if [ "\$1" -gt 1 ]; then systemctl try-restart $name; fi
		fi
		exit 0
		%preun
		if [ "\$1" = 0 ] && [ -d /run/systemd/system ]; then
			systemctl disable --now $(cd "$root/usr/lib/systemd/system" && echo $name.service *.timer | sed 's/ \*\.timer//')
		fi
		exit 0
		%postun
		if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
		exit 0
	SPEC
	rpmbuild --quiet -bb --target "$rpm_arch-linux" --define "_topdir $top" "$top/$name.spec"
	cp "$top"/RPMS/*/*.rpm "$dist/"
	rm -rf "$root" "$top"
done
