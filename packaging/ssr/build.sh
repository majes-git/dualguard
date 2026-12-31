#!/bin/bash
# Builds the plugin for the conductor of Session Smart Routers:
# packaging/ssr/build.sh VERSION. DIST is the output directory. Needs rpmbuild.
# The number of the run on GitHub is the release, so a later build replaces an earlier one.
# A test has it as a fourth number: 1.4.0.24 becomes the package 1.4.0-24.
set -euo pipefail
cd "$(dirname "$0")/../.."
version=$1
# With anything else, the page of the plugins in the conductor fails.
[[ $version =~ ^([0-9]+\.[0-9]+\.[0-9]+)(\.([0-9]+))?$ ]] || { echo "The version needs three numbers, like 1.4.0: $version" >&2; exit 1; }
package_version=${BASH_REMATCH[1]} release=${BASH_REMATCH[3]:-${GITHUB_RUN_NUMBER:-1}}
dist=${DIST:-dist}
mkdir -p "$dist"
root=$(mktemp -d) top=$(mktemp -d)
trap 'rm -rf "$root" "$top"' EXIT
plugins=$root/var/lib/128technology/plugins

install -Dm755 ssr/conductor/plugin.py "$root/usr/libexec/128T-dualguard/plugin.py"
for command in generate_config generate_pillar validator; do
	install -Dm755 /dev/stdin "$root/usr/libexec/128T-dualguard/scripts/$command" <<-SCRIPT
		#!/bin/sh
		exec /usr/libexec/128T-dualguard/plugin.py $command "\$@"
	SCRIPT
done
install -Dm644 /dev/stdin "$root/etc/128technology/plugins/dualguard/generate_config.yaml" <<<"modes: [json]"
install -Dm644 ssr/conductor/dualguard.yang "$root/var/plugins/dualguard/yang/dualguard.yang"
install -Dm644 -t "$root/var/plugins/dualguard/presentation" ssr/conductor/presentation/*.json
# The routers get these from the conductor.
install -Dm644 -t "$plugins/salt/dualguard" ssr/router/init.sls ssr/router/network.sh ssr/router/state.py ssr/router/command.py ssr/commands.yaml
install -Dm644 ssr/commands.yaml "$root/etc/128technology/plugins/command/128T-dualguard.yaml"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
	-ldflags="-s -w -X github.com/majes-git/dualguard/internal/about.Version=$version" \
	-o "$plugins/salt/dualguard/dualguard-server" ./cmd/dualguard-server
# The conductor copies the data model and the forms to these places when it
# starts. An image upgrade would lose them and could not read its configuration.
install -Dm644 /dev/stdin "$root/etc/ssr-upgrade/data-transfer.d/90-dualguard-plugin.yml" <<-YAML
	version: "2.1"
	data:
	  - dataset: DualGuard plugin
	    operations:
	      - upgrade
	      - reinstall
	    files:
	      - /etc/128technology/plugins/command/128T-dualguard.yaml
	      - /var/model/plugins/dualguard.yang
	      - /var/nodejs/data/presentation/edit/plugins/dualguard*.json
	    directories:
	      - /etc/128technology/dualguard-certificates/
	      - /etc/128technology/plugins/dualguard/
	      - /usr/libexec/128T-dualguard/
	      - /var/lib/128technology/plugins/salt/dualguard/
YAML
install -dm700 "$root/etc/128technology/dualguard-certificates"
install -Dm644 LICENSE "$root/usr/share/licenses/128T-dualguard/LICENSE"

cat >"$top/plugin.spec" <<-SPEC
	%global debug_package %{nil}
	%global __os_install_post %{nil}
	%global _build_id_links none
	Name: 128T-dualguard
	Version: $package_version
	Release: $release
	Summary: DualGuard VPN server for Session Smart Routers
	License: MIT
	URL: https://github.com/majes-git/dualguard
	Requires: openssl
	Requires: python3
	Requires: 128T-plugin-api(3.0)
	Requires: 128T-plugin-support-files
	AutoReqProv: no
	%description
	Plugin for the conductor of Session Smart Routers. It installs and configures
	DualGuard, a WireGuard VPN with TOTP login and ML-KEM keys, on the routers.
	%install
	cp -a $root/. %{buildroot}/
	%files
	%dir %attr(0700, root, root) /etc/128technology/dualguard-certificates
	/etc/128technology/plugins/command/128T-dualguard.yaml
	/etc/128technology/plugins/dualguard
	/etc/ssr-upgrade/data-transfer.d/90-dualguard-plugin.yml
	/usr/libexec/128T-dualguard
	/usr/share/licenses/128T-dualguard
	/var/lib/128technology/plugins/salt/dualguard
	/var/plugins/dualguard
	%postun
	# Only for a removal, not for an update. The SSR would keep the copies of the data
	# model and the forms: its own cleanup fails without the list of files of the package.
	if [ "\$1" = 0 ]; then
		plugins=/var/lib/128technology/plugins
		if [ -e \$plugins/dualguard-configured ]; then
			echo "dualguard is still in the configuration of a router, so its data model stays in /var/model/plugins."
			echo "The README of the plugin describes how to remove it."
		else
			rm -f /var/model/plugins/dualguard.yang /var/model/plugins/dualguard.yin /var/plugins/.dualguard.cache
			rm -f /var/nodejs/data/presentation/edit/plugins/dualguard.json /var/nodejs/data/presentation/edit/plugins/dualguard-*.json
		fi
		rm -rf \$plugins/salt/data/dualguard \$plugins/dualguard-addresses.json \$plugins/dualguard-configured
		rm -rf /var/cache/salt/minion/files/plugins/dualguard /var/cache/salt/minion/files/plugins/data/dualguard
		rm -f /etc/ssr-upgrade/external-packages.d/128T-dualguard
	fi
	exit 0
SPEC
rpmbuild --quiet -bb --target x86_64-linux --define "_topdir $top" "$top/plugin.spec"
cp "$top"/RPMS/*/*.rpm "$dist/"
