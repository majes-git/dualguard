#!/bin/bash
# Tests the VPN over TLS in network namespaces: a client in a network that
# blocks UDP, before and during a session.
# Run as root: test/fallback.sh [BINDIR]. DUALGUARD_USERSPACE=1 selects wireguard-go.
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
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	for ns in fb-client fb-server; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp" /etc/dualguard/profiles/fallback.dgconf
	exit $status
}
trap cleanup EXIT

step() { echo "== $* ($SECONDS s)"; }
fail() { echo "FAILED: $*"; exit 1; }
client() { ip netns exec fb-client "$@"; }
server() { ip netns exec fb-server "$@"; }
reach() { client ping -c 1 -W 1 192.168.51.1 >/dev/null; }
wait_for() { # SECONDS NAME COMMAND...
	local end=$((SECONDS + $1)) name=$2
	shift 2
	until "$@"; do ((SECONDS < end)) || fail "$name"; sleep 0.5; done
}
uses() { [[ $("$bin/dualguard" status) == *"Server: "*"$1"* ]]; }
server_uses_tls() { [[ $(server "$bin/dualguard-server" status) == *"203.0.113.2:"*"(TLS)"* ]]; }
block_udp() { server iptables -I INPUT -i s0 -p udp -j DROP; }
allow_udp() { server iptables -D INPUT -i s0 -p udp -j DROP; }
code() {
	python3 -I - "$(sed -n 's/^TOTP = //p' "$DUALGUARD_CONFIG")" "${1:-0}" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time
	key = base64.b32decode(sys.argv[1])
	mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}

ip netns add fb-client
ip netns add fb-server
ip link add c0 netns fb-client type veth peer name s0 netns fb-server
ip -n fb-client link set lo up
ip -n fb-server link set lo up
ip -n fb-client addr add 203.0.113.2/24 dev c0
ip -n fb-client link set c0 up
ip -n fb-client route add default via 203.0.113.1
ip -n fb-server addr add 203.0.113.1/24 dev s0
ip -n fb-server link set s0 up
ip -n fb-server addr add 192.168.51.1/32 dev lo # stands in for the network behind the VPN
# Like many distributions. The replies of the server must still get through.
client sysctl -qw net.ipv4.conf.all.rp_filter=1 net.ipv4.conf.c0.rp_filter=1

"$bin/dualguard-server" init --endpoint 203.0.113.1 >/dev/null
sed -i 's/^#Fallback/Fallback/; s/^SessionLifetime = .*/&\nKeyRenewal = 10s/' "$DUALGUARD_CONFIG"
(cd "$tmp" && "$bin/dualguard-server" user add fallback --address auto >/dev/null)
grep -qx "Fallback = https://203.0.113.1" "$tmp/fallback.dgconf" || fail "the profile has no address for TLS"
sed -i '/^Fallback/d' "$tmp/fallback.dgconf" # like an older profile
start_server() {
	ip netns exec fb-server "$bin/dualguard-server" run 2>>"$tmp/server.log" & server=$!
	pids+=($server)
	for i in {1..50}; do [[ -S $DUALGUARD_SOCKET ]] && break; sleep 0.1; done
}
start_server
ip netns exec fb-client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
for i in {1..50}; do grep -q ready "$tmp/client.log" && break; sleep 0.1; done
"$bin/dualguard" import "$tmp/fallback.dgconf"
client ping -c 1 -W 1 192.168.51.1 >/dev/null || fail "network" # directly
server iptables -I INPUT -i s0 -d 192.168.51.1 -j DROP # from now on only through the VPN

step "UDP comes first"
"$bin/dualguard" up fallback --code "$(code)" >/dev/null
reach || fail "not reachable over UDP"
uses "203.0.113.1:51820" || fail "UDP is not in use"
grep -q "^Fallback = https://203.0.113.1$" /etc/dualguard/profiles/fallback.dgconf || fail "the profile did not get the address for TLS"

step "UDP is blocked during the session"
block_udp
client ping -i 0.2 -w 40 192.168.51.1 >"$tmp/ping.log" & ping=$!
wait_for 40 "no change to TLS" uses "203.0.113.1:443 (TLS)"
wait_for 10 "not reachable over TLS" reach
server_uses_tls || fail "the server does not show the client"
wait $ping || true
tail -2 "$tmp/ping.log" | head -1

step "the server restarts while TLS is in use"
client ping -i 0.1 -w 20 192.168.51.1 >"$tmp/ping.log" & ping=$!
sleep 1
kill $server; wait $server || true
rm -f "$DUALGUARD_SOCKET"
start_server
wait $ping || true
tail -2 "$tmp/ping.log" | head -1
received=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' "$tmp/ping.log")
((received > 100)) || fail "the connection was interrupted for too long"
uses "(TLS)" || fail "TLS is not in use after the restart"

step "UDP works again"
allow_udp
# A new connection makes the client look for UDP. Otherwise it takes minutes.
# Only a packet from the client breaks the old one.
server iptables -I INPUT -p tcp --dport 443 -j REJECT --reject-with tcp-reset
client ping -c 5 -i 0.2 -W 1 192.168.51.1 >/dev/null || true
server iptables -D INPUT -p tcp --dport 443 -j REJECT --reject-with tcp-reset
wait_for 30 "no return to UDP" uses "203.0.113.1:51820"
wait_for 10 "not reachable after the return" reach
"$bin/dualguard" down
wait_for 5 "session is left over" grep -q "session ended (logout)" "$tmp/server.log"

step "login without UDP"
block_udp
SECONDS=0
client timeout 40 tcpdump -U -i c0 -nn -w "$tmp/dump.pcap" 2>/dev/null & dump=$!
pids+=($dump)
"$bin/dualguard" up fallback --code "$(code 1)" >/dev/null
echo "   connected after $SECONDS s"
uses "203.0.113.1:443 (TLS)" || fail "TLS is not in use"
reach || fail "not reachable"
ip netns exec fb-server python3 -I -c '
import socket
s = socket.create_server(("192.168.51.1", 9000))
while True:
    c = s.accept()[0]
    c.sendall(bytes(50 << 20))
    c.close()' & pids+=($!)
sleep 1
client python3 -I -c '
import socket, time
start, n = time.time(), 0
c = socket.create_connection(("192.168.51.1", 9000), 5)
while b := c.recv(1 << 20): n += len(b)
assert n == 50 << 20, n
print("   %.0f Mbit/s" % (n * 8e-6 / (time.time() - start)))'
sleep 11 # one renewal of the key
reach || fail "not reachable after a renewal"
tac "$tmp/client.log" | sed "/tunnel is up/q" | grep "renewing the key" && fail "renewal failed"
kill $dump; wait $dump 2>/dev/null || true
[[ -z $(tcpdump -nn -r "$tmp/dump.pcap" tcp and not port 443 2>/dev/null) ]] || fail "TCP traffic leaves outside of the tunnel"
"$bin/dualguard" down
wait_for 5 "session is left over" bash -c "(( \$(grep -c 'session ended (logout)' '$tmp/server.log') == 2 ))"

step "nothing answers without the profile"
web() { client curl --noproxy '*' -ksS -o /dev/null -w '%{http_code}' "https://203.0.113.1$1" -H "Connection: Upgrade" -H "Upgrade: websocket" --http1.1; }
[[ $(web /) == 404 && $(web /tunnel/x/login) == 404 ]] || fail "unexpected answer"

step "Fallback = off"
EDITOR="sed -i s/^Fallback.*/Fallback=off/" "$bin/dualguard" edit fallback
if out=$("$bin/dualguard" up fallback --code 000000 2>&1); then fail "login succeeded"; fi
[[ $out == *"does not respond"* ]] || fail "expected no response, got: $out"
step "passed"
