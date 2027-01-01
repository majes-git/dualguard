#!/bin/bash
# Connects the client to common WireGuard servers in a network namespace.
# Run as root: test/wireguard.sh [BINDIR]. Needs wg from wireguard-tools, and
# wireguard-go with DUALGUARD_USERSPACE=1, which selects it on both sides.
# QUICK=1 skips the part that waits until the handshake is too old.
set -euo pipefail
export LC_ALL=C # the texts of the client depend on the language

bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
pids=()
cleanup() {
	status=$?
	if [[ -f $tmp/commands.conf ]]; then cat "$tmp/commands.conf" >/etc/dualguard/commands.conf; fi
	((status)) && { echo "--- client"; cat "$tmp/client.log" || true; }
	for name in wg-a wg-b both slash1 wrong office; do "$bin/dualguard" remove $name &>/dev/null || true; done
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	for ns in wg-client wg-server; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
in_client() { ip netns exec wg-client "$@"; }
in_server() { ip netns exec wg-server "$@"; }
# The server also answers outside of the tunnel, so the route counts, too.
reach() { grep -q "dev dg1" <<<"$(in_client ip route get "$1")" && in_client ping -c 2 -i 0.2 -W 1 "$1" >/dev/null; }
status() { "$bin/dualguard" status; }
keepalive() { # only the kernel tells
	[[ -n ${DUALGUARD_USERSPACE:-} ]] || grep -qP "\t$1$" <<<"$(in_client wg show dg1 persistent-keepalive)" || fail "the keepalive is not $1"
}
is() { grep -q "State: *$1" <<<"$(status)" || fail "not $1: $(status)"; }

step "network and servers"
ip netns add wg-client; ip netns add wg-server
ip -n wg-client link set lo up; ip -n wg-server link set lo up
ip link add c0 netns wg-client type veth peer name s0 netns wg-server
ip -n wg-client addr add 203.0.113.2/24 dev c0
ip -n wg-client link set c0 up
ip -n wg-client route add default via 203.0.113.1
ip -n wg-server addr add 203.0.113.1/24 dev s0
ip -n wg-server addr add 198.51.100.1/32 dev s0
ip -n wg-server addr add 192.0.2.1/32 dev lo # stands for the Internet
ip -n wg-server link set s0 up
client_key=$(wg genkey) psk=$(wg genpsk)
declare -A key
serve() { # INTERFACE PORT NETWORK [PSK]
	key[$1]=$(wg genkey)
	if [[ -n ${DUALGUARD_USERSPACE:-} ]]; then
		ip netns exec wg-server wireguard-go -f "$1" 2>/dev/null & pids+=($!)
		for i in {1..50}; do in_server wg show "$1" &>/dev/null && break; sleep 0.1; done
	else
		ip -n wg-server link add "$1" type wireguard
	fi
	in_server wg set "$1" listen-port "$2" private-key <(echo "${key[$1]}") \
		peer "$(wg pubkey <<<"$client_key")" ${4:+preshared-key <(echo "$4")} allowed-ips "$3.2/32"
	ip -n wg-server addr add "$3.1/24" dev "$1"
	ip -n wg-server link set "$1" up
}
serve srv-a 51830 10.8.0 "$psk"
serve srv-b 51831 10.9.0
peer() { # INTERFACE ENDPOINT ALLOWED_IPS
	printf '[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\n' "$(wg pubkey <<<"${key[$1]}")" "$2" "$3"
}
interface() { printf '[Interface]\nPrivateKey = %s\nAddress = %s\n' "$client_key" "$1"; }

ip netns exec wg-client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
for i in {1..50}; do grep -q ready "$tmp/client.log" && break; sleep 0.1; done

step "one network, with a pre-shared key and commands that must not run"
{
	interface 10.8.0.2/32
	echo "PostUp = touch $tmp/owned"
	echo "PreUp = touch $tmp/owned"
	peer srv-a 203.0.113.1:51830 10.8.0.0/24
	echo "PresharedKey = $psk"
	echo "PersistentKeepalive = 7"
} >"$tmp/wg-a.conf"
"$bin/dualguard" import "$tmp/wg-a.conf" | tee "$tmp/out"
grep -q "ignored: PostUp, PreUp" "$tmp/out" || fail "the ignored commands are not named"
"$bin/dualguard" up wg-a
reach 10.8.0.1 || fail "the server is not reachable"
grep -q "dev c0" <<<"$(in_client ip route get 192.0.2.1)" || fail "other traffic goes through the tunnel"
keepalive 7
"$bin/dualguard" down
in_client ip link show dg1 &>/dev/null && fail "the interface stays after disconnecting"
[[ ! -e $tmp/owned ]] || fail "a command from the file was run"

step "commands of the administrator, a failure disconnects"
cp /etc/dualguard/commands.conf "$tmp/commands.conf"
printf '[wg-a]\nPostUp = touch %s/up\nPostUp = false\nPostDown = touch %s/down\n' "$tmp" "$tmp" >/etc/dualguard/commands.conf
if out=$("$bin/dualguard" up wg-a 2>&1); then fail "connected although a command failed"; fi
[[ $out == *"PostUp: command 2 failed"* && -e $tmp/up && -e $tmp/down ]] || fail "unexpected: $out"
in_client ip link show dg1 &>/dev/null && fail "the interface stays"
is disconnected
chmod 666 /etc/dualguard/commands.conf
if out=$("$bin/dualguard" up wg-a 2>&1); then fail "commands from an unprotected file were accepted"; fi
[[ $out == *"only root"* ]] || fail "unexpected: $out"
chmod 600 /etc/dualguard/commands.conf
cat "$tmp/commands.conf" >/etc/dualguard/commands.conf

step "everything through the tunnel, no keepalive"
{ interface 10.9.0.2/24; peer srv-b 203.0.113.1:51831 "0.0.0.0/0, ::/0"; } >"$tmp/wg-b.conf"
"$bin/dualguard" import "$tmp/wg-b.conf"
"$bin/dualguard" up wg-b
reach 192.0.2.1 || fail "nothing is reachable through the tunnel"
keepalive off

step "switching to two servers at once"
{
	interface 10.8.0.2/24; echo "Address = 10.9.0.2/24"
	peer srv-a 203.0.113.1:51830 10.8.0.0/24; echo "PresharedKey = $psk"
	peer srv-b 203.0.113.1:51831 10.9.0.0/24
} >"$tmp/both.conf"
"$bin/dualguard" import "$tmp/both.conf"
"$bin/dualguard" up both >/dev/null
grep -q 0x77673266 <<<"$(in_client ip rule)" && fail "routing rules are left over"
reach 10.8.0.1 || fail "the first server is not reachable"
reach 10.9.0.1 || fail "the second server is not reachable"

step "two halves instead of a default route"
{ interface 10.9.0.2/32; peer srv-b 198.51.100.1:51831 "0.0.0.0/1, 128.0.0.0/1"; } >"$tmp/slash1.conf"
"$bin/dualguard" import "$tmp/slash1.conf"
"$bin/dualguard" up slash1 >/dev/null
reach 192.0.2.1 || fail "nothing is reachable through the tunnel"

step "a changed profile, and a server that does not know the key"
EDITOR="sed -i s/^Name.*/Name=office/;s/198.51.100.1/203.0.113.1/" "$bin/dualguard" edit slash1
"$bin/dualguard" up office >/dev/null
reach 192.0.2.1 || fail "nothing is reachable with the changed profile"
{ interface 10.9.0.2/32 | sed "s|^PrivateKey.*|PrivateKey = $(wg genkey)|"; peer srv-b 203.0.113.1:51831 0.0.0.0/0; } >"$tmp/wrong.conf"
"$bin/dualguard" import "$tmp/wrong.conf"
if out=$("$bin/dualguard" up wrong 2>&1); then fail "connected with a wrong key"; fi
[[ $out == *"does not respond"* ]] || fail "unexpected error: $out"
in_client ip link show dg1 &>/dev/null && fail "the interface stays"
grep -q 0x77673266 <<<"$(in_client ip rule)" && fail "routing rules are left over"
is disconnected

if [[ -z ${QUICK:-} ]]; then
	step "an idle tunnel stays connected, a dead one is noticed"
	"$bin/dualguard" up wg-b >/dev/null
	reach 10.9.0.1
	sleep 200
	is connected
	in_server ip link set s0 down
	in_client ping -i 1 -w 40 10.9.0.1 >/dev/null || true
	is interrupted
	grep -q "dev dg1" <<<"$(in_client ip route get 192.0.2.1)" || fail "traffic leaks"
	in_server ip link set s0 up
	in_client ping -i 1 -w 12 10.9.0.1 >/dev/null || true
	is connected
fi
step "passed"
