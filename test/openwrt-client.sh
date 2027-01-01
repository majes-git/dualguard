#!/bin/bash
# Tests the client for OpenWrt in QEMU, with a YubiKey from test/virtualcard at the USB:
# host -- (lan) OpenWrt (wan) -- server. Run as root on Linux, needs docker, go, cpio,
# bsdtar, ssh and qemu-system-x86:
# test/openwrt-client.sh RELEASE BINDIR DIST, for example with 25.12.7. DIST has the packages.
# TPM=crb or TPM=tis uses a TPM with this interface instead of the YubiKey, needs swtpm.
# The kernel and its modules are the ones of OpenWrt, from the images of its SDK.
# QUICK=1 leaves out the slow step. KEEP=1 leaves everything running, for test/luci-client.js.
set -euo pipefail
export LC_ALL=C
release=$1 bin=$(realpath "$2") dist=$(realpath "$3")
cd "$(dirname "$0")/.."
tmp=${TMP_DIR:-/tmp/dualguard-openwrt-client}
lan=172.31.4 wan=172.31.5
spaces=(owc-vm owc-lan owc-server)

remove() {
	for ns in "${spaces[@]}"; do
		ip netns pids $ns 2>/dev/null | xargs -r kill || true
		ip netns del $ns 2>/dev/null || true
	done
	[[ ! -e $tmp/tpm/pid ]] || kill "$(cat "$tmp/tpm/pid")" 2>/dev/null || true
	rm -rf "$tmp"
}
cleanup() {
	status=$?
	if ((status)); then
		router logread 2>/dev/null | tail -n 50 || tail -n 40 "$tmp/console.log" || true
		for log in card server; do echo "--- $log"; tail -n 20 "$tmp/$log.log" || true; done
	fi
	[[ -n ${KEEP:-} ]] || remove
	exit $status
}
trap cleanup EXIT
step() { echo "== $* ($SECONDS s)"; }
fail() { echo "FAILED: $*"; exit 1; }
wait_for() { # SECONDS COMMAND...
	local end=$((SECONDS + $1))
	shift
	until "$@" >/dev/null 2>&1; do ((SECONDS < end)) || fail "timeout: $*"; sleep 0.5; done
}
router() {
	ip netns exec owc-lan ssh -q -i "$tmp/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
		-o ControlMaster=auto -o ControlPath="$tmp/ssh" -o ControlPersist=60 root@$lan.2 "$@"
}
rpc() { router "ubus call luci.dualguard-client '$1' '${2:-{\}}'"; } # what the pages of LuCI use
request() { rpc request "{\"request\": $1}"; }
field() { python3 -I -c 'import json, sys; v = json.load(sys.stdin); print(eval(sys.argv[1], {"v": v}))' "$1"; }
status() { [[ $(rpc status | field "$1") == "${2:-True}" ]]; }
manage() { DUALGUARD_CONFIG="$tmp/server/server.conf" DUALGUARD_SOCKET="$tmp/server/sock" DUALGUARD_STATE="$tmp/server/state" DUALGUARD_RUNTIME="$tmp/server/run" "$bin/dualguard-server" "$@"; }
monitor() { printf '{"execute":"qmp_capabilities"}\n%s\n' "$1" | python3 -I -c '
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
for line in sys.stdin: s.sendall(line.encode()); time.sleep(0.3)
print(s.recv(65536).decode())' "$tmp/monitor"; }
lan() { ip netns exec owc-lan "$@"; }
code() { # new ones, because each works once
	python3 -I - "$(cat "$tmp/totp")" "$tmp/used" <<-'PY'
	import base64, hashlib, hmac, os, struct, sys, time
	secret = sys.argv[1]
	step = int(open(sys.argv[2]).read()) + 1 if os.path.exists(sys.argv[2]) else 0
	step = max(step, int(time.time()) // 30)
	while step > time.time() // 30 + 1: time.sleep(0.5)
	open(sys.argv[2], "w").write(str(step))
	mac = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", step), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}

step "OpenWrt $release"
remove
mkdir -p "$tmp"/{root,server}
ssh-keygen -q -t ed25519 -N '' -f "$tmp/key"
container=$(docker create "openwrt/rootfs:x86-64-$release")
# straight into the format of the kernel, which takes several archives in a row
docker export "$container" | bsdtar -cf "$tmp/base" --format newc --exclude 'dev/*' --exclude .dockerenv @-
docker rm "$container" >/dev/null
root=$tmp/root
mkdir -p "$root"/{etc/dropbear,etc/uci-defaults,dev}
cp "$tmp/key.pub" "$root/etc/dropbear/authorized_keys"
chmod 600 "$root/etc/dropbear/authorized_keys"
mkdir -p "$root/root/dist"
cp "$dist"/{dualguard,luci-app-dualguard-client,luci-i18n-dualguard-client-de}-[0-9]*.apk "$root/root/dist/"
docker run --rm --entrypoint sh "openwrt/imagebuilder:x86-64-$release" -c 'cat build_dir/target-*/linux-*/bzImage' >"$tmp/kernel"
# The packages of OpenWrt are not reachable from every computer, but their content is.
kmod() { # NAME DEPENDS MODULES
	mkdir -p "$tmp/$1/etc/modules.d"
	docker run --rm --entrypoint sh "openwrt/sdk:x86-64-$release" -euc '
		cd build_dir/target-*/linux-*/linux-*/
		directory=lib/modules/${PWD##*/linux-}
		mkdir -p "/tmp/x/$directory"
		for m in "$@"; do find . -name "$m.ko" -exec cp {} "/tmp/x/$directory/" \;; done
		tar -C /tmp/x -c .' - $3 | tar -C "$tmp/$1" -x
	[[ $(find "$tmp/$1" -name '*.ko' | wc -l) == $(wc -w <<<"$3") ]] || fail "modules are missing in $1"
	printf '%s\n' $3 | tr - _ >"$tmp/$1/etc/modules.d/50-$1"
	mkdir -p "$tmp/$1/lib/apk/packages"
	(cd "$tmp/$1"; find etc lib/modules -type f | sed 's|^|/|') >"$tmp/$1.list"
	mv "$tmp/$1.list" "$tmp/$1/lib/apk/packages/"
	printf '#!/bin/sh\nexport root= pkgname=%s\n. /lib/functions.sh\ndefault_postinst\n' "$1" >"$tmp/postinst"
	docker run --rm -v "$tmp:$tmp" alpine:3.23 apk mkpkg --script post-install:"$tmp/postinst" --files "$tmp/$1" --output "$tmp/$1.apk" --info name:$1 --info version:1-r1 --info arch:noarch --info "depends:$2"
	mv "$tmp/$1.apk" "$root/root/dist/"
}
kmod kmod-wireguard "" "udp_tunnel ip6_udp_tunnel libchacha chacha-x86_64 libchacha20poly1305 libpoly1305 poly1305-x86_64 libcurve25519-generic kpp curve25519-x86_64 libcurve25519 wireguard"
kmod kmod-usb-acm "" cdc-acm
if [[ -n ${TPM:-} ]]; then
	mkdir "$root/root/tpm"
	kmod kmod-tpm "" tpm
	if [[ $TPM == tis ]]; then
		kmod kmod-tpm-tis kmod-tpm "tpm_tis_core tpm_tis"
		mv "$root/root/dist/kmod-tpm-tis.apk" "$root/root/tpm/"
	else
		cp "$dist"/kmod-dualguard-tpm-crb-*.apk "$root/root/tpm/"
	fi
	mv "$root/root/dist/kmod-tpm.apk" "$root/root/tpm/"
fi
cat >"$root/etc/uci-defaults/99-test" <<-UCI
	uci set network.lan.ipaddr=$lan.2/24
	uci set network.wan.proto=static
	uci set network.wan.ipaddr=$wan.2/24
	uci set network.wan.gateway=$wan.1
	uci -q delete network.wan6
	uci set dhcp.lan.ignore=1
	uci commit
UCI
mknod "$root/dev/console" c 5 1
# as in the images of OpenWrt that run from RAM, for the jails of its services
cat >"$root/init" <<-'INIT'
	#!/bin/sh
	mkdir /new
	mount -t tmpfs tmpfs /new
	for d in /*; do [ "$d" = /new ] || cp -a "$d" /new/; done
	exec switch_root /new /sbin/init
INIT
chmod 755 "$root/init"
chmod 700 "$root/etc/dropbear"
(cat "$tmp/base"; cd "$root"; find . | cpio -o -H newc -R 0:0 --quiet) | gzip -1 >"$tmp/initrd"

step "networks"
for ns in "${spaces[@]}"; do ip netns add $ns; ip -n $ns link set lo up; done
ip netns exec owc-vm sysctl -qw net.ipv4.ip_forward=0
for net in lan wan; do
	ns=owc-$net; [[ $net == lan ]] || ns=owc-server
	ip -n owc-vm link add br-$net type bridge
	ip -n owc-vm tuntap add tap-$net mode tap
	ip -n owc-vm link add v-$net type veth peer name eth0 netns $ns
	for i in tap-$net v-$net; do ip -n owc-vm link set $i master br-$net up; done
	ip -n owc-vm link set br-$net up
	ip -n $ns link set eth0 up
	ip -n $ns addr add ${!net}.3/24 dev eth0
done
ip -n owc-lan route add default via $lan.2
ip -n owc-server addr add 10.50.0.1/32 dev lo # the office

usb='"driver":"usb-ccid","id":"reader","bus":"xhci.0"' card='"driver":"ccid-card-passthru","id":"card","bus":"reader.0","chardev":"card"'
devices=(-device "{$usb}" -device "{$card}")
if [[ -n ${TPM:-} ]]; then
	mkdir "$tmp/tpm"
	swtpm socket --tpm2 --tpmstate dir="$tmp/tpm" --ctrl type=unixio,path="$tmp/tpm/socket" --daemon --pid file="$tmp/tpm/pid"
	devices=(-chardev socket,id=tpm,path="$tmp/tpm/socket" -tpmdev emulator,id=tpm0,chardev=tpm -device tpm-$TPM,tpmdev=tpm0)
fi
ip netns exec owc-vm qemu-system-x86_64 -m 1024 -smp 2 -nodefaults -no-reboot -display none -kernel "$tmp/kernel" -initrd "$tmp/initrd" -append "console=ttyS0" \
	-serial file:"$tmp/console.log" -qmp unix:"$tmp/monitor",server=on,wait=off -device virtio-rng-pci \
	-netdev tap,id=n0,ifname=tap-lan,script=no,downscript=no -device virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01 \
	-netdev tap,id=n1,ifname=tap-wan,script=no,downscript=no -device virtio-net-pci,netdev=n1,mac=52:54:00:00:00:02 \
	-device qemu-xhci,id=xhci -chardev socket,id=card,host=127.0.0.1,port=5600,server=on,wait=off \
	"${devices[@]}" >"$tmp/qemu.log" 2>&1 &
go build -o "$tmp/virtualcard" ./test/virtualcard
[[ -n ${TPM:-} ]] || ip netns exec owc-vm "$tmp/virtualcard" 127.0.0.1:5600 2>"$tmp/card.log" &
wait_for 240 router true
router uname -a

step "installation"
router 'apk add --force-non-repository --no-network --allow-untrusted --repositories-file /dev/null /root/dist/*.apk'
router sed -i '"s/JOURNAL_STREAM=1/JOURNAL_STREAM=1 DUALGUARD_CCID=08e6/"' /etc/init.d/dualguard # the reader of QEMU
router "/etc/init.d/dualguard restart; uci show dualguard-client; uci show firewall | grep dgclient"
router '[ "$(uci get firewall.dgclient.name)$(uci get firewall.dgclient_lan.dest)" = vpnvpn ]' || fail "wrong zone"
# an update from 1.4.3, with a rule of the user, and then a vpn zone of the user
router 'uci set firewall.dgclient.name=dgclient; uci set firewall.dgclient_lan.dest=dgclient; uci add firewall rule; uci set firewall.@rule[-1].src=dgclient; uci commit firewall'
migrate() { router 'PKG_UPGRADE=1 sh -s' <packaging/openwrt/client/etc/uci-defaults/90-dualguard-client; }
migrate; migrate
router '[ "$(uci get firewall.dgclient.name)$(uci get firewall.dgclient_lan.dest)$(uci get firewall.@rule[-1].src)" = vpnvpnvpn ]' || fail "the zone kept its old name"
router 'uci delete firewall.@rule[-1]; uci set firewall.dgclient.name=dgclient; uci set firewall.dgclient_lan.dest=dgclient; uci set firewall.mine=zone; uci set firewall.mine.name=vpn; uci commit firewall'
migrate
router '[ "$(uci get firewall.dgclient.name)$(uci get firewall.dgclient_lan.dest)" = dgclientdgclient ]' || fail "two zones with the same name"
router 'uci delete firewall.mine; uci commit firewall'
migrate
router 'fw4 check && /etc/init.d/firewall reload; nft list chain inet fw4 forward_vpn >/dev/null' || fail "no zone vpn"
wait_for 30 status 'v["running"]'
status 'v["status"]["state"]' disconnected || fail "wrong state"

if [[ -n ${TPM:-} ]]; then
	step "the driver of the TPM"
	rpc status | field 'v["hardware"]["devices"][0]["error"]' | tee "$tmp/error"
	grep -q "missing (package kmod-.*tpm-$TPM for kernel $(router uname -r))" "$tmp/error" || fail "wrong message"
	router 'apk add --force-non-repository --no-network --allow-untrusted --repositories-file /dev/null /root/tpm/*.apk; dmesg | grep -i tpm; ls /dev/tpm*'
	wait_for 10 status '"error" in v["hardware"]["devices"][0]' False
fi

step "a key in the hardware"
wait_for 20 status 'len(v["hardware"]["devices"] or [])' 1
rpc status | field 'v["hardware"]'
key=$(rpc status | field 'v["hardware"]["devices"][0]["id"]')
grep -qx None <<<"$(request "{\"command\": \"generate_hardware\", \"hardware\": \"$key\"}" | field 'v.get("error")')" || fail "no key"
wait_for 30 status 'v["hardware"]["devices"][0].get("ready")'
rpc status | field 'v["hardware"]'
router dualguard hardware-key
request "{\"command\": \"generate_hardware\", \"hardware\": \"$key\"}" >/dev/null # not without a confirmation
wait_for 10 status 'bool(v["hardware"].get("job", {}).get("error"))'

step "server"
manage init --endpoint $wan.3 --address 10.77.0.1/24 --routes 10.77.0.0/24,10.50.0.0/24 --dns 10.50.0.1 >/dev/null
sed -i 's/^#DNSDomains.*/DNSDomains = server.example/' "$tmp/server/server.conf"
manage user add router --address auto --out "$tmp/router.dgconf" >/dev/null
sed -n 's/^TOTP = //p' "$tmp/server/server.conf" >"$tmp/totp"
serve() { DUALGUARD_USERSPACE=1 DUALGUARD_CONFIG="$tmp/server/server.conf" DUALGUARD_SOCKET="$tmp/server/sock" DUALGUARD_STATE="$tmp/server/state" DUALGUARD_RUNTIME="$tmp/server/run" \
	ip netns exec owc-server "$bin/dualguard-server" run 2>>"$tmp/server.log" & echo $! >"$tmp/server.pid"; }
serve
ip netns exec owc-server python3 -I -c '
import http.server, socket, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(self.client_address[0].encode())
    def log_message(self, *a): pass
def names():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("10.50.0.1", 53))
    while True:
        q, a = s.recvfrom(512)
        end = q.index(b"\0", 12) + 5
        ok = q[12:end].startswith(b"\3srv\4corp\7example\0\0\1")
        s.sendto(q[:2] + (b"\x85\x80\0\1\0\1\0\0\0\0" if ok else b"\x85\x80\0\1\0\0\0\0\0\0") + q[12:end] + (b"\xc0\x0c\0\1\0\1\0\0\0\5\0\4\x0a\x32\0\1" if ok else b""), a)
threading.Thread(target=names, daemon=True).start()
http.server.ThreadingHTTPServer(("", 80), H).serve_forever()' &
wait_for 10 manage status

step "login with a code"
profile=$(python3 -I -c 'import json, sys; print(json.dumps(open(sys.argv[1]).read()))' "$tmp/router.dgconf")
[[ $(request "{\"command\": \"import\", \"file\": \"router.dgconf\", \"profile\": $profile}" | field 'v["name"]') == router ]] || fail "no import"
office() { [[ $(lan curl -s -m 4 http://10.50.0.1/) == 10.77.0.* ]]; }
if office; then fail "the office is reachable without the VPN"; fi
answer=$(request '{"command": "connect", "name": "router", "code": "000000"}')
grep -qi code <<<"$answer" || fail "no error for a wrong code: $answer"
answer=$(request "{\"command\": \"connect\", \"name\": \"router\", \"code\": \"$(code)\"}")
[[ $(field 'v.get("error")' <<<"$answer") == None ]] || fail "$answer"
wait_for 10 status 'v["status"]["state"]' connected
wait_for 20 office
router 'ip rule; wg show 2>/dev/null; ls /sys/class/net'

step "the office cannot reach the router and its network"
address=$(rpc status | field 'v["status"]["addresses"][0].split("/")[0]')
if ip netns exec owc-server curl -s -m 3 -o /dev/null "http://$address/"; then fail "the VPN reaches LuCI"; fi

step "the key needs the permission of the server"
status '"hardware_key" in (v["status"].get("biometrics") or [])' False || fail "allowed without a rule"
[[ $(request "{\"command\": \"register_hardware\", \"hardware\": \"$key\", \"code\": \"$(code)\"}" | tee "$tmp/answer" | field 'v.get("error")') != None ]] || fail "registered without a rule"
grep -q "does not allow hardware keys for this user" "$tmp/answer" || fail "$(cat "$tmp/answer")"
manage user 2fa router --allow hardware_key
answer=$(request "{\"command\": \"register_hardware\", \"hardware\": \"$key\", \"code\": \"$(code)\"}")
[[ $(field 'v.get("error")' <<<"$answer") == None ]] || fail "$answer"
manage user biometrics router
status 'v["hardware"]["profile"]' router || fail "does not stay connected"
status 'v["hardware"]["keys"]' "{'router': ['$key']}" || fail "does not show the key of the profile"
router dualguard hardware-key | grep "set up for router"

step "names in the VPN"
router "uci add_list dualguard-client.client.domain=corp.example; uci commit dualguard-client; reload_config"
wait_for 10 router 'logread | grep "service stops"'
wait_for 40 status 'v["status"].get("state")' connected # by itself, without a code
wait_for 20 office
router 'cat /tmp/dnsmasq*.d/dualguard-client.conf'
wait_for 15 router 'nslookup srv.corp.example 127.0.0.1 | grep 10.50.0.1'
router 'grep -x server=/server.example/10.50.0.1 /tmp/dnsmasq*.d/dualguard-client.conf' || fail "the domain of the server is missing"

logins() { router 'logread | grep -c "login with the hardware key" || true'; }
again() { (($(logins) > $1)) && status 'v["status"].get("state")' connected; } # by itself
# A click on Disconnect pauses the logins until the user connects again, also with the key.
reconnect() {
	request '{"command": "disconnect"}' >/dev/null
	status 'v["hardware"].get("paused")' || fail "no pause"
	answer=$(request '{"command": "connect", "name": "router", "mode": "hardware"}')
	[[ $(field 'v.get("error")' <<<"$answer") == None ]] || fail "$answer"
	wait_for 20 office
	before=$(logins)
}

if [[ -z ${QUICK:-} ]]; then
step "the server ends the session"
reconnect
manage kick router
wait_for 20 grep -q 'session ended (ended by administrator)' "$tmp/server.log"
# The server tells the client at once
wait_for 20 again "$before"
wait_for 20 office
fi

step "the session expires"
printf '[Server]\nSessionLifetime = 1m\n' >"$tmp/server/local.conf"
kill "$(cat "$tmp/server.pid")"
sleep 2
serve
wait_for 10 manage status
reconnect
wait_for 100 again "$before"
wait_for 20 office
status 'v["hardware"].get("paused")' None || fail "still paused"

step "all traffic through the VPN"
printf '[Server]\nRoutes = 0.0.0.0/0\n' >"$tmp/server/local.conf"
kill "$(cat "$tmp/server.pid")"
sleep 2
serve
wait_for 10 manage status
router /etc/init.d/dualguard restart # for the new routes
wait_for 90 router 'ip rule | grep -q 32103'
wait_for 80 status 'v["status"]["routes"]' "['0.0.0.0/0']"
wait_for 20 office
ip netns exec owc-server ip addr add 203.0.113.9/32 dev lo # only the VPN leads there
[[ $(lan curl -s -m 5 http://203.0.113.9/) == 10.77.0.* ]] || fail "the Internet is not behind the VPN"
router 'cat /tmp/dnsmasq*.d/dualguard-client.conf; nslookup srv.corp.example 127.0.0.1 | grep 10.50.0.1' || fail "no DNS"
router 'ping -c 1 -W 3 203.0.113.9' >/dev/null || fail "the router itself has no Internet"

if [[ -z ${TPM:-} ]]; then
step "without the YubiKey"
monitor '{"execute":"device_del","arguments":{"id":"reader"}}' >/dev/null
wait_for 15 status 'len(v["hardware"]["devices"] or [])' 0
office || fail "the session ends without the key"
router /etc/init.d/dualguard restart
sleep 8
status 'v["status"]["state"]' connected && fail "connected without the key"
rpc status | field 'v["status"]'
if office; then fail "the office is reachable without the VPN"; fi

step "the YubiKey is back"
monitor "{\"execute\":\"device_add\",\"arguments\":{$usb}}" >/dev/null
monitor "{\"execute\":\"device_add\",\"arguments\":{$card}}" >/dev/null
ip netns exec owc-vm "$tmp/virtualcard" 127.0.0.1:5600 2>>"$tmp/card.log" &
wait_for 80 status 'v["status"]["state"]' connected # it tries once per minute
wait_for 20 office
fi

step "disconnect"
request '{"command": "disconnect"}' >/dev/null
sleep 8
status 'v["hardware"]["paused"], v["status"]["state"]' "(True, 'disconnected')" || fail "connects again although the user does not want that"
router 'test ! -e /tmp/dnsmasq*.d/dualguard-client.conf && ! ip rule | grep -q 3210 && test ! -e /sys/class/net/dg1' || fail "the VPN leaves something"

if [[ -n ${KEEP:-} ]]; then echo "still running"; trap - EXIT; exit; fi

step "removal"
router 'apk del --no-network --repositories-file /dev/null luci-i18n-dualguard-client-de luci-app-dualguard-client dualguard'
router '! uci show firewall | grep dgclient && ! ls /etc/rc.d | grep dualguard && test ! -e /usr/bin/dualguard && test -s /etc/dualguard/profiles/router.dgconf' || fail "wrong files after the removal"
echo OK
