#!/bin/bash
# Connects a common WireGuard client to dualguard-server as a WireGuard device,
# next to a user with a second factor. Run as root: test/device.sh [BINDIR].
# Needs wg from wireguard-tools, and wireguard-go with DUALGUARD_USERSPACE=1,
# which selects it on both sides.
set -euo pipefail

bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
export DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/server.sock DUALGUARD_STATE=$tmp/state DUALGUARD_RUNTIME=$tmp/run
pids=()
cleanup() {
	status=$?
	if ((status)); then
		echo "--- server"; cat "$tmp/server.log" || true
		echo "--- client"; cat "$tmp/client.log" || true
	fi
	"$bin/dualguard" remove dev-user &>/dev/null || true
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	for ns in dev-client dev-server dev-phone; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
server() { ip netns exec dev-server "$bin/dualguard-server" "$@"; }
# The first attempts may fall into the pause between two handshakes.
reach() { ip netns exec "$1" ping -c 1 -w "${2:-12}" 10.99.0.1 >/dev/null; }
code() {
	python3 -I - "$(sed -n 's/^TOTP = //p' "$DUALGUARD_CONFIG")" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time
	mac = hmac.new(base64.b32decode(sys.argv[1]), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}
start_server() {
	rm -f "$DUALGUARD_SOCKET"
	ip netns exec dev-server "$bin/dualguard-server" run 2>>"$tmp/server.log" & server=$!
	pids+=($server)
	for i in {1..50}; do [[ -S $DUALGUARD_SOCKET ]] && break; sleep 0.1; done
}
stop_server() { kill $server; wait $server || true; }
connect() { # FILE, like the WireGuard app
	ip -n dev-phone link del wg0 2>/dev/null || true
	if [[ -n ${DUALGUARD_USERSPACE:-} ]]; then
		ip netns exec dev-phone wireguard-go -f wg0 &>/dev/null & pids+=($!)
		for i in {1..50}; do ip netns exec dev-phone wg show wg0 &>/dev/null && break; sleep 0.1; done
	else
		ip -n dev-phone link add wg0 type wireguard
	fi
	ip netns exec dev-phone wg setconf wg0 <(wg-quick strip "$1")
	for address in $(sed -n 's/^Address = //p' "$1" | tr -d ,); do ip -n dev-phone addr add "$address" dev wg0; done
	ip -n dev-phone link set wg0 up mtu "$(sed -n 's/^MTU = //p' "$1")"
	ip -n dev-phone route add 10.99.0.0/24 dev wg0
}

step "network, server, and a user with a second factor"
for name in client phone server; do ip netns add dev-$name; ip -n dev-$name link set lo up; done
net=0
for name in client phone; do
	ip link add w0 netns dev-$name type veth peer name $name netns dev-server
	ip -n dev-$name addr add 203.0.113.$((net + 2))/30 dev w0
	ip -n dev-server addr add 203.0.113.$((net + 1))/30 dev $name
	ip -n dev-$name link set w0 up; ip -n dev-server link set $name up
	ip -n dev-$name route add default via 203.0.113.$((net + 1))
	net=$((net + 4))
done
"$bin/dualguard-server" init --endpoint 203.0.113.1 --routes 10.99.0.0/24 >/dev/null
cd "$tmp"
"$bin/dualguard-server" user add dev-user --address auto >/dev/null
start_server
ip netns exec dev-client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
for i in {1..50}; do grep -q ready "$tmp/client.log" && break; sleep 0.1; done
"$bin/dualguard" import dev-user.dgconf
"$bin/dualguard" up dev-user --code "$(code)" >/dev/null
reach dev-client || fail "the user is not connected"

step "the first device does not disturb the session"
grep -q TunnelKey "$DUALGUARD_CONFIG" && fail "the key is stored without a device"
server user add phone --address auto --wireguard | grep "no second factor"
grep -q ended "$tmp/server.log" && fail "a session ended"
reach dev-client 2 || fail "the user lost the connection"
[[ $(stat -c %a phone.conf) == 600 ]] || fail "others can read the profile"
connect "$tmp/phone.conf"
reach dev-phone || fail "the device is not connected"
server status
grep -q "^phone .*203.0.113.6:.*never (WireGuard device)" <<<"$(server status)" || fail "the status does not show the device"

step "a device has no session to end and no second factor"
if out=$(server kick phone 2>&1); then fail "kicked a device"; fi
[[ $out == *"until you disable or remove it"* ]] || fail "unexpected error: $out"

step "the device and the session survive a restart"
stop_server; start_server
reach dev-client 5 || fail "the user lost the connection"
reach dev-phone 5 || fail "the device lost the connection"

step "the device survives a reboot of the server"
stop_server
rm "$DUALGUARD_RUNTIME/sessions.json"
start_server
reach dev-phone 30 || fail "the device lost the connection"
reach dev-client 2 && fail "the session survived"

step "a standby server with the same configuration admits the device"
stop_server
mkdir standby; cp "$DUALGUARD_CONFIG" standby/
export DUALGUARD_CONFIG=$tmp/standby/server.conf DUALGUARD_STATE=$tmp/standby/state DUALGUARD_RUNTIME=$tmp/standby/run
start_server
connect "$tmp/phone.conf"
reach dev-phone || fail "the device is not connected"

step "a disabled device is out, and its profile works again later"
server user disable phone
reach dev-phone 8 && fail "the device is still connected"
server user enable phone
connect "$tmp/phone.conf"
reach dev-phone 30 || fail "the device is not connected again"

step "after a reset, only the new profile works"
server user reset phone --out new.conf | grep "no second factor"
reach dev-phone 8 && fail "the old profile still works"
connect "$tmp/new.conf"
reach dev-phone 30 || fail "the new profile does not work"

step "a removed device is out"
server user remove phone
reach dev-phone 8 && fail "the device is still connected"
step "passed"
