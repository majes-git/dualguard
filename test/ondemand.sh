#!/bin/bash
# Lets a WireGuard profile connect on demand while the client moves between two
# networks that only differ in their router. Run as root:
# test/ondemand.sh [BINDIR]. DUALGUARD_USERSPACE=1 selects wireguard-go.
set -euo pipefail

bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
export LC_ALL=C DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/server.sock DUALGUARD_STATE=$tmp/state DUALGUARD_RUNTIME=$tmp/run
pids=()
cleanup() {
	status=$?
	if ((status)); then
		echo "--- server"; cat "$tmp/server.log" || true
		echo "--- client"; cat "$tmp/client.log" || true
	fi
	"$bin/dualguard" remove od-phone &>/dev/null || true
	"$bin/dualguard" remove od-user &>/dev/null || true
	"$bin/dualguard" forget office &>/dev/null || true
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	for ns in od-client od-server; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
client() { "$bin/dualguard" "$@"; }
move() { # MAC of the router
	ip -n od-client link set w0 down
	ip -n od-server link set client down
	sleep 6 # the client looks every five seconds
	ip -n od-server link set client address "$1" up
	ip -n od-client link set w0 up
	ip -n od-client route replace default via 203.0.113.1
}
connected() { client status | grep -q "od-phone" && ip netns exec od-client ping -c 1 -W 2 10.99.0.1 >/dev/null; }
within() { # SECONDS COMMAND...
	local end=$((SECONDS + $1)); shift
	until "$@"; do ((SECONDS < end)) || return 1; sleep 1; done
}
office=02:00:00:00:00:01 hotel=02:00:00:00:00:02 station=02:00:00:00:00:03

step "network, server and profiles"
for name in client server; do ip netns add od-$name; ip -n od-$name link set lo up; done
ip link add w0 netns od-client type veth peer name client netns od-server
ip -n od-client addr add 203.0.113.2/30 dev w0
ip -n od-server addr add 203.0.113.1/30 dev client
move $office
"$bin/dualguard-server" init --endpoint 203.0.113.1 --routes 10.99.0.0/24 >/dev/null
cd "$tmp"
"$bin/dualguard-server" user add od-user >/dev/null
"$bin/dualguard-server" user add od-phone --wireguard >/dev/null
ip netns exec od-server "$bin/dualguard-server" run 2>"$tmp/server.log" & pids+=($!)
ip netns exec od-client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
within 10 grep -q ready "$tmp/client.log" || fail "no service"
client import od-user.dualguard >/dev/null
client import od-phone.conf >/dev/null

step "nobody could ask for a second factor on Linux"
client on-demand od-user && fail "accepted"

step "nothing happens in the network where the user turns it on, or trusts it"
client on-demand od-phone | tee on; grep -q "203.0.113.1 (not trusted)" on || fail "wrong network"
sleep 12; connected && fail "connected too early"
client trust office | grep -q "Trusted: office (router 203.0.113.1 $office)" || fail "not trusted"

step "connects in another network, and keeps the connection in the office"
move $hotel
within 40 connected || fail "not connected"
move $office
within 20 connected || fail "the connection is gone"

step "stays quiet in the office"
client down
move $hotel; within 40 connected || fail "not connected in the hotel"
client down
sleep 12; connected && fail "connected although the user has disconnected"
move $office; sleep 12; connected && fail "connected in the office"

step "connects again in the next network"
move $station
within 40 connected || fail "not connected at the station"

step "connects only in selected networks"
client down
client on-demand od-phone --selected | grep -q "(not selected)" || fail "wrong mode"
client select station | grep -q "Selected: station (router 203.0.113.1 $station)" || fail "not selected"
move $hotel; sleep 8; connected && fail "connected in a network that was not selected"
move $station
within 40 connected || fail "not connected in the selected network"
client forget station >/dev/null

step "on demand is off"
client on-demand off | grep -q "On demand: off" || fail "not off"
client down
move $hotel; sleep 8; connected && fail "connected although it is off"
step "passed"
