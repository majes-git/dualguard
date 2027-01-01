#!/bin/bash
# Tests the repository for OpenWrt, updates from it, and that the packages come back
# after an upgrade of OpenWrt. Run as root on Linux:
# test/openwrt-updates.sh IMAGE DIST NEXT, for example with openwrt/rootfs:x86-64-25.12.6.
# NEXT has the same packages as DIST with a higher version. KEEP=1 leaves the router running
# with an update that is not installed yet, for test/luci-updates.js.
set -euo pipefail
export LC_ALL=C
image=$1 dist=$(realpath "$2") next=$(realpath "$3")
cd "$(dirname "$0")/.."
box=dualguard-openwrt-updates tmp=$(mktemp -d)
net=172.31.3 web=http://172.31.3.1:8480

remove() {
	docker rm -f $box >/dev/null 2>&1 || true
	pkill -f "http.server 8480" || true
	docker network rm $box >/dev/null 2>&1 || true
}
cleanup() {
	status=$?
	if ((status)); then
		processes || true
		router logread | grep -v "crond\|dnsmasq" | tail -n 40 || true
	fi
	if [[ -n ${KEEP:-} ]] && ((!status)); then exit; fi
	remove
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT
# What every process of the router is waiting for, seen from outside, in case none of them answers.
processes() {
	local pid
	docker top $box -eo pid,ppid,stat,etime,args
	for pid in $(docker top $box -eo pid,comm | awk '$2 ~ /^(procd|ubusd|logd|ubus|init)$/ {print $1}'); do
		echo "--- $pid $(tr '\0' ' ' <"/proc/$pid/cmdline"): $(cat "/proc/$pid/wchan")"
		cat "/proc/$pid/stack"
		ls -l "/proc/$pid/fd" | awk '{print $9, $10, $11}'
	done 2>&1
}
step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
router() { # one of these commands has blocked a whole run on GitHub
	local status=0
	timeout 120 docker exec -i $box "$@" || status=$?
	((status != 124)) || echo "no answer after 120 s: $*" >&2
	return $status
}
wait_for() { for _ in {1..80}; do "$@" >/dev/null 2>&1 && return; sleep 0.5; done; fail "timeout: $*"; }
version() { router apk query --installed --fields version --format json "$1" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)[0]["version"])'; }
serve() { rm -rf "$tmp/web/dualguard/openwrt"; cp -r "$tmp/$1" "$tmp/web/dualguard/openwrt"; }
start() { # [BACKUP]: a router with the original image, like after sysupgrade
	docker rm -f $box >/dev/null 2>&1 || true
	# There is only one log of the kernel for all containers and the computer itself. If two programs
	# read it, logd can wait for ever, and then every program that logs something, so it gets an empty one.
	docker create --name $box --privileged --network $box --ip $net.2 "$image" \
		sh -c 'mkfifo /root/kmsg; exec 9<>/root/kmsg; mount --bind /root/kmsg /proc/kmsg; umount /etc/hosts; [ ! -e /root/backup.tgz ] || tar -C / -xzf /root/backup.tgz; echo '$web/base/packages.adb' >/etc/apk/repositories.d/distfeeds.list; exec /sbin/init' >/dev/null
	docker cp -q "$tmp/base.pem" $box:/etc/apk/keys/openwrt-test.pem
	[[ -z ${1:-} ]] || docker cp -q "$1" $box:/root/backup.tgz
	docker start $box >/dev/null
	wait_for router sh -c 'logread | grep "init complete"'
}
network() { # without the bridge, which does not work in every container
	router sh -c "uci -q delete network.@device[0]; uci set network.lan.device=eth0; uci set network.lan.ipaddr=$net.2/24; uci -q delete network.wan; uci -q delete network.wan6; uci set dhcp.lan.ignore=1; uci commit; /etc/init.d/network restart"
	wait_for router ping -c 1 -W 1 $net.1
}

step "repositories"
remove
docker network create --subnet $net.0/24 $box >/dev/null
mkdir -p "$tmp"/{web/base,web/dualguard,kmod}
new_key() { openssl ecparam -name prime256v1 -genkey -noout; }
key=$(new_key)
APK_SIGNING_KEY=$key packaging/openwrt/repository.sh "$dist" "$tmp/first" >/dev/null
APK_SIGNING_KEY=$key packaging/openwrt/repository.sh "$next" "$tmp/second" >/dev/null
cmp "$tmp/first/dualguard.pem" "$tmp/second/dualguard.pem"
APK_SIGNING_KEY=$(new_key) packaging/openwrt/repository.sh "$next" "$tmp/foreign" >/dev/null
# the kernel modules of OpenWrt, whose own repositories are not reachable from every computer
new_key >"$tmp/base.key"
openssl pkey -in "$tmp/base.key" -pubout -out "$tmp/base.pem"
docker run --rm -v "$tmp:$tmp" alpine:3.23 sh -euc "cd $tmp/web/base
	for name in kmod-wireguard kmod-usb-acm; do apk mkpkg --files $tmp/kmod --output \$name-1-r1.apk --info name:\$name --info version:1-r1 --info arch:noarch; done
	apk mkndx --allow-untrusted --sign-key $tmp/base.key --output packages.adb *.apk" >/dev/null
serve first
(cd "$tmp/web" && exec python3 -I -m http.server 8480 --bind $net.1 >/dev/null 2>&1) &
start
network

step "installation from the repository"
packages="dualguard-updates dualguard-server luci-app-dualguard luci-i18n-dualguard-de"
router sh -c "echo $web/dualguard/openwrt/x86_64/packages.adb >>/etc/apk/repositories"
router sh -c "apk update && apk add $packages" >/dev/null 2>&1 && fail "apk accepts a repository without its key"
router wget -q -O /etc/apk/keys/dualguard.pem $web/dualguard/openwrt/dualguard.pem
router sh -c "apk update && apk add $packages" >"$tmp/log" 2>&1 || { cat "$tmp/log"; fail "the installation"; }
first=$(version dualguard-server)
router sh -c "uci set dualguard.server.endpoint=$net.2; uci set dualguard.server.enabled=1; uci commit dualguard; /etc/init.d/dualguard-server restart"
wait_for router dualguard-server status
router dualguard-server user add max-laptop --address auto >/dev/null

step "automatic updates"
router sh -c '! grep -s dualguard /etc/crontabs/root' || fail "updates are on by default"
router reload_config # the first call only notes the state
router sh -c 'echo "7 7 * * * other" >>/etc/crontabs/root; uci set dualguard-updates.updates.auto=1; uci set dualguard-updates.updates.time=03:05; uci commit dualguard-updates; reload_config'
wait_for router grep -qx '5 3 \* \* \* /usr/libexec/dualguard-updates update' /etc/crontabs/root
wait_for router pgrep crond # the restart comes after the new line
router grep -q "7 7" /etc/crontabs/root || fail "other lines of the crontab are gone"
router /usr/libexec/dualguard-updates update
grep -q "no newer version" <<<"$(router logread)" || fail "an update without a new version"
serve foreign
router /usr/libexec/dualguard-updates update || true
[[ $(version dualguard-server) == "$first" ]] || fail "an update with a foreign key was installed"
serve second
apk=$(echo "$tmp"/web/dualguard/openwrt/x86_64/dualguard-server-*.apk)
printf x | dd of="$apk" bs=1 seek=100000 conv=notrunc status=none
router /usr/libexec/dualguard-updates update && fail "a changed package was accepted"
[[ $(version dualguard-server) == "$first" ]] || fail "a changed package was installed"
serve second
# through cron itself
router sh -c 'sed -i "s/^5 3/* */" /etc/crontabs/root; /etc/init.d/cron restart'
for _ in {1..75}; do [[ $(version dualguard-server) == "$first" ]] || break; sleep 1; done
wait_for router sh -c 'logread | grep "dualguard-updates: updated"'
second=$(version dualguard-server)
[[ $second != "$first" && $(version luci-i18n-dualguard-de) == "$second" ]] || fail "not everything is updated"
wait_for router dualguard-server status
router /etc/init.d/dualguard-updates start
router grep -q '^5 3' /etc/crontabs/root || fail "the crontab is not repaired"
[[ $(router uci get dualguard-updates.updates.time) == 03:05 ]] || fail "the update changes settings"

step "upgrade of OpenWrt"
router sysupgrade -b /root/backup.tgz
docker cp -q $box:/root/backup.tgz "$tmp/backup.tgz"
router /etc/init.d/dualguard-updates boot
router test ! -e /etc/dualguard-updates/packages || fail "the list of a backup is left"
mv "$tmp/web/dualguard/openwrt" "$tmp/web/away" # first without the repository
start "$tmp/backup.tgz"
router test ! -e /usr/bin/dualguard-server || fail "the image already has the server"
wait_for router sh -c 'logread | grep "still missing.* luci-app-dualguard"'
# another upgrade before the packages are back must not lose anything
router sysupgrade -b /root/backup.tgz
docker cp -q $box:/root/backup.tgz "$tmp/backup.tgz"
grep -qx luci-app-dualguard <<<"$(tar -xzOf "$tmp/backup.tgz" etc/dualguard-updates/packages)" || fail "the second upgrade forgets the packages"
grep -qx etc/dualguard/server.conf <<<"$(tar -tzf "$tmp/backup.tgz")" || fail "the second upgrade forgets the users"
start "$tmp/backup.tgz"
mv "$tmp/web/away" "$tmp/web/dualguard/openwrt"
wait_for router sh -c 'logread | grep "all packages are installed"'
for package in $packages; do [[ $(version $package) == "$second" ]] || fail "$package is missing"; done
wait_for router dualguard-server status
grep -q max-laptop <<<"$(router dualguard-server user list)" || fail "the user is gone"
grep -q "firewall.dualguard=zone" <<<"$(router uci show firewall)" || fail "the zone is gone"
router sh -c 'find /etc /lib /usr -name "*.apk-new" | grep . && exit 1; true' || fail "conflicts between old and new files"
router test ! -e /etc/dualguard-updates/pending || fail "the restore does not end"
router grep -q '^5 3' /etc/crontabs/root || fail "automatic updates are off after the upgrade"

step "a package that is no longer wanted"
router apk del luci-i18n-dualguard-de >/dev/null
router /etc/init.d/dualguard-updates boot
sleep 2
router test ! -e /lib/apk/packages/luci-i18n-dualguard-de.list || fail "it came back"

if [[ -n ${KEEP:-} ]]; then
	serve first
	router /etc/init.d/log restart
	router sh -c "uci set dualguard-updates.updates.auto=0; uci commit; apk del ${packages% *}; apk update; apk add $packages" >/dev/null
	serve second
	echo "still running: http://$net.2/"
	exit
fi

step "removal"
router apk del $packages >/dev/null
router sh -c '! grep dualguard /etc/crontabs/root && ! ls /etc/rc.d | grep dualguard && test ! -e /usr/libexec/dualguard-updates' || fail "wrong files after the removal"
echo "OK"
