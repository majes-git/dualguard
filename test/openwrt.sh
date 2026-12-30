#!/bin/bash
# Tests the packages for OpenWrt in a container with the original system:
# client -- (wan) OpenWrt (lan) -- host. Run as root on Linux:
# test/openwrt.sh IMAGE BINDIR DIST NEXT, for example with openwrt/rootfs:x86-64-25.12.6.
# BINDIR has the client, NEXT the same packages with a higher version. KEEP=1 leaves everything running, for example for test/luci.js.
set -euo pipefail
export LC_ALL=C
image=$1 bin=$(realpath "$2") dist=$(realpath "$3") next=$(realpath "$4")
cd "$(dirname "$0")/.."
box=dualguard-openwrt tmp=$(mktemp -d)
wan=172.31.1 lan=172.31.2
pids=()

remove() {
	docker rm -f $box >/dev/null 2>&1 || true
	for ns in owrt-client owrt-lan owrt-inet; do
		ip netns pids $ns 2>/dev/null | xargs -r kill || true # after KEEP=1
		ip netns del $ns 2>/dev/null || true
		ip link del $ns 2>/dev/null || true
	done
	docker network rm $box-wan $box-lan >/dev/null 2>&1 || true
	rm -rf /etc/netns/owrt-client /etc/dualguard/profiles/openwrt.dgconf
}
cleanup() {
	status=$?
	if ((status)); then docker exec $box logread | tail -n 60 || true; cat "$tmp/client.log" || true; fi
	if [[ -n ${KEEP:-} ]] && ((!status)); then exit; fi
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	remove
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT
step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
router() { docker exec -i $box "$@"; }
wait_for() { for _ in {1..60}; do "$@" >/dev/null 2>&1 && return; sleep 0.5; done; fail "timeout: $*"; }
in_client() { ip netns exec owrt-client "$@"; }
rpc() { router ubus call luci.dualguard "$@"; } # what the pages of LuCI use
api() { rpc request "{\"method\": \"$1\", \"path\": \"$2\", \"body\": ${3:-{\}}}"; }
field() { python3 -I -c 'import json, sys; v = json.load(sys.stdin); print(eval(sys.argv[1], {"v": v}))' "$1"; }
code() { # TOTP_URL [STEPS]
	python3 -I - "$@" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time, urllib.parse
	secret = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)["secret"][0]
	steps = int(sys.argv[2]) if len(sys.argv) > 2 else 0
	mac = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", int(time.time()) // 30 + steps), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}

step "OpenWrt from $image"
remove
docker network create --subnet $lan.0/24 $box-lan >/dev/null
docker network create --subnet $wan.0/24 $box-wan >/dev/null
docker create --name $box --privileged --network $box-lan --ip $lan.2 "$image" /sbin/init >/dev/null
docker network connect --ip $wan.2 $box-wan $box
docker start $box >/dev/null
wait_for router ubus call service list '{"name": "uhttpd"}'
wait_for router sh -c 'logread | grep "init complete"'
device() { # NETWORK: docker does not promise an order
	router grep -l "$(docker inspect -f "{{(index .NetworkSettings.Networks \"$box-$1\").MacAddress}}" $box)" /sys/class/net/eth0/address /sys/class/net/eth1/address | cut -d/ -f5
}
# without the bridge, which does not work in every container
router sh -c "uci -q delete network.@device[0]; uci set network.lan.device=$(device lan); uci set network.wan.device=$(device wan); uci set network.lan.ipaddr=$lan.2/24; uci set network.wan.proto=static; uci set network.wan.ipaddr=$wan.2/24
	uci set network.wan.gateway=$wan.1; uci set dhcp.lan.ignore=1; uci commit; /etc/init.d/network restart; /etc/init.d/dnsmasq restart"

attach() { # NAMESPACE NETWORK ADDRESS
	ip netns add $1
	ip link add $1 type veth peer name eth0 netns $1
	ip link set $1 up master br-$(docker network inspect -f '{{.Id}}' $box-$2 | cut -c1-12)
	ip -n $1 link set lo up
	ip -n $1 addr add $3/24 dev eth0
	ip -n $1 link set eth0 up
}
attach owrt-client wan $wan.3
attach owrt-inet wan $wan.4
attach owrt-lan lan $lan.3
ip -n owrt-lan route add default via $lan.2
ip -n owrt-inet addr add 198.51.100.1/32 dev lo # behind the provider, not in the network of the client
wait_for router ip route replace 198.51.100.1 via $wan.4
wait_for ip netns exec owrt-lan ping -c 1 -W 1 $lan.2
wait_for ip netns exec owrt-client ping -c 1 -W 1 $wan.2

step "installation"
# /tmp is a file system of its own, which docker cp does not see
docker cp -q "$dist" $box:/root/dist
docker cp -q "$next" $box:/root/next
if router test -x /usr/bin/apk; then
	# The packages of OpenWrt are not reachable from every computer, and its
	# kernel module does not fit the kernel here.
	mkdir "$tmp/kmod"
	docker run --rm -v "$tmp:$tmp" alpine:3.23 apk mkpkg --files "$tmp/kmod" --output "$tmp/kmod.apk" --info name:kmod-wireguard --info version:1-r1 --info arch:noarch
	docker cp -q "$tmp/kmod.apk" $box:/root/kmod.apk
	install() { router sh -c 'apk add --no-network --allow-untrusted --repositories-file /dev/null '"$*"; }
	remove_package() { router apk del --no-network --repositories-file /dev/null "$@"; }
	install /root/kmod.apk '/root/dist/*.apk'
	upgrade() { install '/root/next/*.apk'; }
else
	mkdir -p "$tmp/kmod/control"
	printf 'Package: kmod-wireguard\nVersion: 1\nArchitecture: all\n' >"$tmp/kmod/control/control"
	echo 2.0 >"$tmp/kmod/debian-binary"
	tar -C "$tmp/kmod/control" -czf "$tmp/kmod/control.tar.gz" ./control
	tar -czf "$tmp/kmod/data.tar.gz" -T /dev/null
	tar -C "$tmp/kmod" -czf "$tmp/kmod.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz
	docker cp -q "$tmp/kmod.ipk" $box:/root/kmod.ipk
	router sh -c 'mkdir -p /var/lock; opkg install /root/kmod.ipk'
	install() { router sh -c "opkg install $1/dualguard-server*.ipk $1/luci-app*.ipk $1/luci-i18n*.ipk"; }
	install /root/dist
	upgrade() { install /root/next; }
	remove_package() { router opkg remove "$@"; }
fi
router sh -c 'uci show dualguard; uci show firewall | grep dualguard'
router test -e /etc/rc.d/S95dualguard-server || fail "the service does not start at boot"
wait_for rpc status
[[ $(rpc status | field 'v["running"]') == False ]] || fail "the server runs without settings"

step "settings"
router reload_config # the first call only notes the state
router sh -c "uci set dualguard.server.endpoint=$wan.2; uci set dualguard.server.enabled=1; uci set dualguard.server.fallback=1; uci commit dualguard; reload_config"
wait_for router dualguard-server status
router cat /etc/dualguard/local.conf
router test ! -e /etc/dualguard/local.conf.new || fail "a temporary file is left"
router sh -c '[ "$(stat -c %a /etc/dualguard/local.conf 2>/dev/null || ls -l /etc/dualguard/local.conf | cut -c1-10)" = "-rw-------" ] || [ "$(stat -c %a /etc/dualguard/local.conf)" = 600 ]' || fail "others can read local.conf"
wait_for router sh -c 'nft list ruleset | grep "ubus:dualguard-server"'
router nft list ruleset | grep -E 'dualguard|51820|8446' || true

step "user from LuCI"
answer=$(api POST /v1/users '{"name": "openwrt", "language": "de"}')
field 'v["profile"]' <<<"$answer" >"$tmp/openwrt.dgconf"
url=$(field 'v["totp_url"]' <<<"$answer")
grep -q "^Fallback = https://$wan.2$" "$tmp/openwrt.dgconf" || { cat "$tmp/openwrt.dgconf"; fail "the profile has the wrong port for TLS"; }
[[ $(api POST /v1/users '{"name": "openwrt"}' | field 'v["error"]') == *"already exists"* ]] || fail "no error for a second user with the same name"
[[ $(api POST /v1/users '{"name": "x'"'"'; touch /tmp/hacked"}' | field '"error" in v') == True ]] || fail "a bad name was accepted"
router test ! -e /tmp/hacked || fail "a request can run commands"

step "login through the firewall"
mkdir -p /etc/netns/owrt-client && : >/etc/netns/owrt-client/resolv.conf
in_client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
wait_for grep -q ready "$tmp/client.log"
"$bin/dualguard" import "$tmp/openwrt.dgconf"
in_client ping -c 1 -W 1 $lan.3 >/dev/null && fail "lan is reachable without the VPN"
"$bin/dualguard" up openwrt --code "$(code "$url")"
in_client ping -c 2 -i 0.3 -W 2 $lan.3 >/dev/null || fail "lan is not reachable"

step "what the VPN reaches"
ip netns exec owrt-inet python3 -I -c '
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(self.client_address[0].encode())
    def log_message(self, *a): pass
http.server.HTTPServer(("", 8000), H).serve_forever()' & pids+=($!)
sleep 1
from=$(in_client curl -s -m 5 http://198.51.100.1:8000/)
[[ $from == $wan.2 ]] || fail "the Internet sees $from instead of the router"
python3 -I - >"$tmp/query" <<-'PY'
	import sys
	sys.stdout.buffer.write(b"\x12\x34\x01\0\0\1\0\0\0\0\0\0\7OpenWrt\3lan\0\0\1\0\1")
PY
in_client python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(open(sys.argv[1], "rb").read(), ("10.99.0.1", 53))
assert s.recv(512)[3] & 15 in (0, 3)' "$tmp/query" || fail "no answer from the DNS server of the router"
if in_client curl -s -m 3 -o /dev/null http://10.99.0.1/; then fail "the VPN reaches LuCI although its zone rejects that"; fi

step "status"
rpc status | field '[(u["name"], u["connected"], u["bytes_received"] > 0) for u in v["users"]], v["problems"], v["wireguard"]' | tee "$tmp/status"
grep -q "('openwrt', True, True)\], \[\]" "$tmp/status" || fail "wrong status"
router dualguard-server user log openwrt | grep "logged in" || fail "no login in the log"
rpc log | grep -q "logged in" || fail "no log for LuCI"
router dualguard-server check

step "a restart keeps the session"
router /etc/init.d/dualguard-server restart
sleep 3
wait_for in_client ping -c 1 -W 1 $lan.3
[[ $(rpc status | field 'v["users"][0]["connected"]') == True ]] || fail "the session is gone"

step "update"
before=$(router dualguard-server check | sed -n 's/^Version: *//p')
router uci show dualguard >"$tmp/settings"
router uci show firewall >>"$tmp/settings"
upgrade
wait_for router dualguard-server status
after=$(router dualguard-server check | sed -n 's/^Version: *//p')
[[ $after != "$before" ]] || fail "version $before still runs after the update"
router sh -c 'uci show dualguard; uci show firewall' | cmp - "$tmp/settings" || fail "the update changes settings"
wait_for in_client ping -c 1 -W 1 $lan.3
wait_for rpc status
[[ $(rpc status | field 'v["users"][0]["connected"]') == True ]] || fail "the update ends the session"

step "changed settings"
echo "[Sync]
From = https://192.0.2.1:8444
Token = secret" | router sh -c 'cat >>/etc/dualguard/local.conf'
router sh -c "uci set dualguard.server.issuer='Büro VPN'; uci add_list dualguard.server.forbid_2fa=passkey; uci add_list dualguard.server.forbid_2fa=touch_id; uci commit dualguard; reload_config"
wait_for router sh -c 'dualguard-server config | grep "Issuer = Büro VPN"'
wait_for router sh -c 'dualguard-server config | grep "Forbid2FA = passkey, touch_id"'
router grep -q '^Token = secret$' /etc/dualguard/local.conf || fail "the init script removes other sections"
[[ $(router grep -c '^\[Server\]' /etc/dualguard/local.conf) == 1 ]] || fail "[Server] is there twice"
router sed -i '/^\[Sync\]/,$d' /etc/dualguard/local.conf

step "VPN over TLS on port 443, next to LuCI"
"$bin/dualguard" down
router sh -c 'uclient-fetch -q --no-check-certificate -O - https://127.0.0.1/' | grep -qi luci || fail "LuCI is no longer on port 443"
in_client iptables -A OUTPUT -p udp -d $wan.2 -j DROP
"$bin/dualguard" up openwrt --code "$(code "$url" 1)"
"$bin/dualguard" status | tee "$tmp/status"
grep -q TLS "$tmp/status" || fail "not over TLS"
wait_for in_client ping -c 1 -W 1 $lan.3
in_client iptables -F OUTPUT

step "the server is off"
router sh -c 'uci set dualguard.server.enabled=0; uci commit dualguard; reload_config'
wait_for router sh -c '! nft list ruleset | grep "ubus:dualguard-server"'
[[ $(rpc status | field 'v["running"]') == False ]] || fail "the server still runs"
router sh -c 'uci set dualguard.server.enabled=1; uci commit dualguard; reload_config'
wait_for router dualguard-server status

if [[ -n ${KEEP:-} ]]; then echo "still running: http://$lan.2/"; exit; fi

step "removal"
remove_package luci-i18n-dualguard-de luci-app-dualguard dualguard-server
router sh -c '! uci show firewall | grep dualguard && ! ls /etc/rc.d | grep dualguard && test ! -e /usr/bin/dualguard-server && test -s /etc/dualguard/server.conf' ||
	fail "wrong files after the removal"
echo "OK"
