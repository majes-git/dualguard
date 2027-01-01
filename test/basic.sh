#!/bin/bash
# Devices in the mode Basic: import with a one-time code, connection without a login,
# settings from the server, and the restriction with BasicAllow, also for WireGuard.
# Run as root: test/basic.sh [BINDIR]. DUALGUARD_USERSPACE=1 selects wireguard-go.
set -euo pipefail
export LC_ALL=C # the texts of the client depend on the language

bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
export DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/server.sock DUALGUARD_STATE=$tmp/state DUALGUARD_RUNTIME=$tmp/run
pids=()
cleanup() {
	status=$?
	if ((status)); then
		echo "--- server"; cat "$tmp/server.log" || true
		echo "--- client"; cat "$tmp/client.log" || true
		ip netns exec ba-server nft list ruleset || true
	fi
	for name in ba-phone ba-file ba-strong ba-app; do "$bin/dualguard" remove $name &>/dev/null || true; done
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	for ns in ba-client ba-server ba-lan; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
server() { ip netns exec ba-server "$bin/dualguard-server" "$@"; }
in_client() { ip netns exec ba-client "$@"; }
client() { "$bin/dualguard" "$@"; }
reach() { in_client ping -c 1 -W 1 "$1" >/dev/null; }
# web ADDRESS PORT: what the server there answers, which is its own address
web() { in_client curl -s --noproxy '*' --max-time 3 "http://$1:$2/" || true; }
start_server() {
	rm -f "$DUALGUARD_SOCKET"
	ip netns exec ba-server "$bin/dualguard-server" run 2>>"$tmp/server.log" & server=$!
	pids+=($server)
	for i in {1..50}; do [[ -S $DUALGUARD_SOCKET ]] && break; sleep 0.1; done
	[[ -S $DUALGUARD_SOCKET ]] || fail "the server did not start"
}
stop_server() { kill $server; wait $server || true; }
set_key() { # KEY VALUE in [Server]
	sed -i "/^$1 = /d; s|^\[Server\]$|&\n$1 = $2|" "$DUALGUARD_CONFIG"
}

step "network: a client, the server, and a local network behind it"
for name in client server lan; do ip netns add ba-$name; ip -n ba-$name link set lo up; done
ip link add w0 netns ba-client type veth peer name w1 netns ba-server
ip link add l0 netns ba-server type veth peer name l1 netns ba-lan
ip -n ba-client addr add 203.0.113.2/24 dev w0
ip -n ba-server addr add 203.0.113.1/24 dev w1
ip -n ba-server addr add 10.20.0.1/24 dev l0
for a in 15 16 53; do ip -n ba-lan addr add 10.20.0.$a/24 dev l1; done
for link in "client w0" "server w1" "server l0" "lan l1"; do ip -n ba-${link% *} link set ${link#* } up; done
ip -n ba-lan route add default via 10.20.0.1
ip netns exec ba-server sysctl -qw net.ipv4.ip_forward=1
cat >"$tmp/web.py" <<'PY'
import socketserver, sys
class Who(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(4096)
        who = self.request.getsockname()[0].encode()
        self.request.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(who), who))
socketserver.ThreadingTCPServer(("0.0.0.0", int(sys.argv[1])), Who).serve_forever()
PY
for port in 80 53; do ip netns exec ba-lan python3 -I "$tmp/web.py" $port & pids+=($!); done
ip netns exec ba-server python3 -I "$tmp/web.py" 8000 & pids+=($!)

"$bin/dualguard-server" init --endpoint 203.0.113.1 --address 10.99.0.1/24 --routes 10.0.0.0/8 >/dev/null
set_key BasicAddress 10.99.1.0/24
set_key BasicAllow 10.20.0.15
set_key BasicDNS 10.20.0.53
set_key BasicDNSDomains mail.example.com
start_server
cd "$tmp"
ip netns exec ba-client env -u DUALGUARD_CONFIG -u DUALGUARD_SOCKET "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
for i in {1..50}; do grep -q ready "$tmp/client.log" && break; sleep 0.1; done

step "a one-time code replaces the keys"
server user add ba-phone --address auto --basic --code --out phone.dgconf >"$tmp/out"
grep -q "Added the Basic device ba-phone with address 10.99.1.1" out || fail "$(cat out)"
grep -q "^ImportUntil = " "$DUALGUARD_CONFIG" || fail "the code has no end"
server status | grep "^ba-phone .*not imported, code valid until" || fail "$(server status)"
before=$(sed -n '/^Name = ba-phone/,$s/^PublicKey = //p' "$DUALGUARD_CONFIG")
client import phone.dgconf
grep -q "^ImportUntil = " "$DUALGUARD_CONFIG" && fail "the code is still valid"
[[ $(sed -n '/^Name = ba-phone/,$s/^PublicKey = //p' "$DUALGUARD_CONFIG") != "$before" ]] || fail "the server has the key of the code"
client remove ba-phone
if out=$(client import phone.dgconf 2>&1); then fail "the code works twice"; fi
grep -q "already used" <<<"$out" || fail "$out"

step "a new code after the loss of the device"
server user reset ba-phone --code --out again.dgconf >/dev/null
client import again.dgconf

step "it connects without a login and has the settings of Basic"
client up ba-phone
client status
grep -q "10.99.1.1" <<<"$(client status)" || fail "the address is wrong"
grep -q "10.20.0.53" <<<"$(client status)" || fail "the DNS server is wrong"
grep -q "dev dg1" <<<"$(in_client ip route get 10.20.0.15)" || fail "no route to the allowed server"
server status | grep "^ba-phone .*never (Basic)" || fail "$(server status)"

step "BasicAllow limits it, also if the client has other routes"
[[ $(web 10.20.0.15 80) == 10.20.0.15 ]] || fail "the allowed server is not reachable"
[[ $(web 10.20.0.53 53) == 10.20.0.53 ]] || fail "the DNS server is not reachable"
client down
server user add ba-file --address auto --basic --out file.dgconf >/dev/null
sed -i 's|^#Routes = .*|Routes = 10.0.0.0/8|' file.dgconf
client import file.dgconf
client up ba-file
grep -q "dev dg1" <<<"$(in_client ip route get 10.20.0.16)" || fail "the routes of the profile are not in use"
[[ $(web 10.20.0.15 80) == 10.20.0.15 ]] || fail "the allowed server is not reachable"
[[ -z $(web 10.20.0.16 80) ]] || fail "another server is reachable"
[[ -z $(web 10.20.0.53 80) ]] || fail "the DNS server is reachable on another port"
[[ -z $(web 10.99.0.1 8000) ]] || fail "the VPN server is reachable"
reach 10.20.0.16 && fail "another server answers to ping"

step "a device with the WireGuard app gets the same address range and limits"
server user add ba-app --address auto --wireguard --out app.conf >/dev/null
grep -q "^Address = 10.99.1.3/32$" app.conf || fail "$(cat app.conf)"
grep -q "^AllowedIPs = 10.20.0.15/32, 10.20.0.53/32$" app.conf || fail "$(cat app.conf)"
sed -i 's|^AllowedIPs = .*|AllowedIPs = 10.0.0.0/8|; s|^\[Interface\]$|&\nName = ba-app|' app.conf
client down
client import app.conf
client up ba-app
[[ $(web 10.20.0.15 80) == 10.20.0.15 ]] || fail "the allowed server is not reachable"
[[ -z $(web 10.20.0.16 80) ]] || fail "another server is reachable"

step "others are not limited"
server user add ba-strong --address auto --out strong.dgconf >/dev/null
client down
client import strong.dgconf
secret=$(sed -n '/^Name = ba-strong/,$s/^TOTP = //p' "$DUALGUARD_CONFIG")
code=$(python3 -I - "$secret" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time
	mac = hmac.new(base64.b32decode(sys.argv[1]), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
PY
)
client up ba-strong --code "$code"
[[ $(web 10.20.0.16 80) == 10.20.0.16 ]] || fail "a user with a second factor is limited"
client down

step "without BasicAllow, only other firewalls limit the devices"
client up ba-file
sed -i '/^BasicAllow = /d' "$DUALGUARD_CONFIG"
stop_server
ip netns exec ba-server nft list tables | grep dualguard && fail "the rules are still there"
start_server
for i in {1..30}; do [[ $(web 10.20.0.16 80) == 10.20.0.16 ]] && break; sleep 1; done
[[ $(web 10.20.0.16 80) == 10.20.0.16 ]] || fail "the other server is not reachable"

step "a disabled device is out"
server user disable ba-file
reach 10.20.0.15 && fail "the device is still connected"
step "passed"
