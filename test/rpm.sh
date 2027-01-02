#!/bin/bash
# Installs, upgrades and removes the rpm packages in a container.
# Usage: test/rpm.sh IMAGE DIR_WITH_PACKAGES DIR_WITH_NEWER_PACKAGES, as root.
set -euo pipefail
image=$1 old=$(realpath "$2") new=$(realpath "$3") box=dualguard-rpm-${1//[:\/]/-}
trap 'docker rm -f $box >/dev/null 2>&1 || true' EXIT
fail() { echo "FAILED: $*"; in_box journalctl --no-pager -n 30 || true; exit 1; }
in_box() { docker exec $box "$@"; }
pid() { in_box systemctl show -p MainPID dualguard-server | cut -d= -f2; }
start_box() { docker rm -f $box >/dev/null 2>&1 || true; docker run -d --name $box -v "$old:/old:ro" -v "$new:/new:ro" "$@" >/dev/null; }

if [[ $image == centos:7 ]]; then
	echo "== $image: install"
	start_box "$image" sleep infinity
	in_box sh -c 'rpm -i --nodeps /old/dualguard*.x86_64.rpm' # the repositories are gone
	in_box dualguard-server init --endpoint vpn.example.com
	in_box sh -c 'cd /tmp && dualguard-server user add test --address auto' >/dev/null
	in_box dualguard-server user list
	echo "== $image: passed"
	exit
fi

echo "== $image: install"
start_box --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup "$image" \
	sh -c 'for i in 1 2 3; do dnf install -y -q systemd procps-ng && break; done >/dev/null 2>&1; exec /usr/sbin/init'
for i in {1..600}; do grep -qE 'running|degraded' <<<"$(in_box systemctl is-system-running 2>/dev/null)" && break; sleep 0.2; done
in_box sh -c 'rpm -qp --requires /old/dualguard-server*.x86_64.rpm' | grep -F "kmod-wireguard" || fail "the module is not required"
# Containers have no kernel. The firmware is large and only recommended.
download() { # PACKAGES... of the distribution. A mirror is sometimes slow or broken.
	local out
	for _ in {1..3}; do
		out=$(in_box dnf install -y -q "$@" 2>&1) && return
		sleep 5
	done
	echo "$out"
	fail "cannot install $*"
}
download --exclude="linux-firmware*" kernel-modules-core
kernels=$(in_box rpm -qa "kernel*" | sort)
in_box sh -c 'dnf install -y -q /old/dualguard*.x86_64.rpm' >/dev/null
[[ $(in_box rpm -qa "kernel*" | sort) == "$kernels" ]] || fail "another kernel was installed"
in_box systemctl is-active dualguard-server && fail "the service started by itself"
in_box dualguard-server init --endpoint vpn.example.com
in_box systemctl enable --now dualguard-server dualguard
sleep 2
before=$(pid)
[[ $before != 0 ]] || fail "the server does not run"
in_box dualguard-server status
version=$(in_box rpm -q --qf '%{VERSION}' dualguard-server)
in_box dualguard-server version | grep -Fx "dualguard-server $version" || fail "the version is wrong"
in_box dualguard status

echo "== $image: upgrade"
in_box sh -c 'dnf install -y -q /new/dualguard*.x86_64.rpm' >/dev/null
sleep 2
after=$(pid)
[[ $after != 0 && $after != "$before" ]] || fail "the server was not restarted: $before, $after"
in_box systemctl is-enabled dualguard-server
in_box systemctl stop dualguard-server
in_box sh -c 'rpm -U --oldpackage /old/dualguard-server*.x86_64.rpm'
[[ $(pid) == 0 ]] || fail "a stopped server was started"

echo "== $image: remove"
in_box dnf remove -y -q dualguard-server dualguard >/dev/null
in_box pgrep -x dualguard && fail "the client still runs"
in_box test -e /etc/dualguard/server.conf
echo "== $image: passed"
