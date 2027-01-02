#!/bin/bash
# Users with addresses outside of the network of the server, in network namespaces:
# client -- server -- lan. A firewall in the lan can tell the departments apart.
# Run as root: test/addresses.sh [BINDIR]. DUALGUARD_USERSPACE=1 selects wireguard-go.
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
	fi
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	for ns in addr-client addr-server addr-lan; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp" /etc/dualguard/profiles/addr.dgconf
	exit $status
}
trap cleanup EXIT

step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
in_server() { ip netns exec addr-server "$@"; }
manage() { (cd "$tmp" && in_server "$bin/dualguard-server" "$@"); }
code() { # [STEPS OF 30 SECONDS]
	python3 -I - "$(sed -n 's/^TOTP = //p' "$DUALGUARD_CONFIG")" "${1:-0}" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time
	key = base64.b32decode(sys.argv[1])
	mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}
start_server() {
	ip netns exec addr-server "$bin/dualguard-server" run 2>>"$tmp/server.log" & server=$!
	pids+=($server)
	for _ in {1..50}; do [[ -S $DUALGUARD_SOCKET ]] && break; sleep 0.1; done
}
# The lan only lets the sales department in.
reach() { ip netns exec addr-client ping -c 1 -W 2 192.168.50.2 >/dev/null; }
routes() { in_server ip -4 route show dev dg0 | awk '{ print $1 }' | sort | tr '\n' ' '; }
expect_routes() { [[ $(routes) == "$1" ]] || fail "expected the routes $1, got $(routes)"; }

step "network"
for ns in addr-client addr-server addr-lan; do ip netns add $ns; ip -n $ns link set lo up; done
ip link add c0 netns addr-client type veth peer name s0 netns addr-server
ip link add s1 netns addr-server type veth peer name l0 netns addr-lan
ip -n addr-client addr add 203.0.113.2/24 dev c0; ip -n addr-client link set c0 up
ip -n addr-server addr add 203.0.113.1/24 dev s0; ip -n addr-server link set s0 up
ip -n addr-server addr add 192.168.50.1/24 dev s1; ip -n addr-server link set s1 up
ip -n addr-lan addr add 192.168.50.2/24 dev l0; ip -n addr-lan link set l0 up
ip -n addr-lan route add 10.10.0.0/16 via 192.168.50.1
in_server sysctl -qw net.ipv4.ip_forward=1
ip netns exec addr-lan iptables -A INPUT -s 10.10.21.0/24 -j ACCEPT
ip netns exec addr-lan iptables -A INPUT -j DROP

step "users in networks of their own"
manage init --endpoint 203.0.113.1 --address 10.10.20.1/32 --routes 192.168.50.0/24 >/dev/null
grep -q MASQUERADE "$DUALGUARD_CONFIG" && fail "NAT would hide the departments"
if manage user add addr 2>"$tmp/out"; then fail "added a user without an address"; fi
grep -q -- "--address is required" "$tmp/out" || fail "unexpected error: $(cat "$tmp/out")"
if manage user add addr --address auto 2>"$tmp/out"; then fail "auto worked without a network"; fi
manage user add addr --address 10.10.21.0/24 >/dev/null
start_server
expect_routes "10.10.21.1 "

step "a session"
ip netns exec addr-client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
for _ in {1..50}; do grep -q ready "$tmp/client.log" && break; sleep 0.1; done
"$bin/dualguard" import "$tmp/addr.dgconf"
"$bin/dualguard" up addr --code "$(code)"
reach || fail "the lan is not reachable"

step "the session survives a restart"
kill $server; wait $server || true
start_server
expect_routes "10.10.21.1 "
reach || sleep 5; reach || fail "the lan is not reachable after a restart"

step "another department"
manage user address addr 10.10.22.7
expect_routes "10.10.22.7 "
"$bin/dualguard" up addr --code "$(code 1)"
grep -q 10.10.22.7 <<<"$("$bin/dualguard" status)" || fail "the client has another address"
reach && fail "the firewall does not see the new address"
ip netns exec addr-lan iptables -I INPUT -s 10.10.22.0/24 -j ACCEPT
reach || fail "the lan is not reachable from the new address"

step "a removed user leaves no route"
manage user add phone --wireguard --address 10.10.21.0/24 >/dev/null
expect_routes "10.10.21.1 10.10.22.7 "
manage user remove phone
expect_routes "10.10.22.7 "
echo "All tests passed."
