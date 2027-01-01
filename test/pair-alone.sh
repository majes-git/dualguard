#!/bin/bash
# Tests the servers of a pair that make their keys without each other and meet later.
# Run as root: test/pair-alone.sh [BINDIR]
set -euo pipefail

bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
declare -A server
drop=(INPUT -d 127.0.78.0/24 -p tcp -j DROP)

cleanup() {
	status=$?
	if ((status)); then for n in 1 2; do echo "--- $n"; cat "$tmp/$n.log" || true; done; fi
	iptables -D "${drop[@]}" 2>/dev/null || true
	kill $(jobs -p) 2>/dev/null || true
	wait || true
	for n in 1 2; do ip netns del alone-$n 2>/dev/null || true; done
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

step() { echo "== $* ($SECONDS s)"; }
fail() { echo "FAILED: $*"; exit 1; }
wait_for() { # SECONDS NAME COMMAND...
	local end=$((SECONDS + $1)) name=$2
	shift 2
	until "$@" >/dev/null 2>&1; do ((SECONDS < end)) || fail "$name"; sleep 0.2; done
}
on() { # NUMBER COMMAND... with the files of this server
	local n=$1
	shift
	exec env DUALGUARD_CONFIG="$tmp/$n/server.conf" DUALGUARD_SOCKET="$tmp/$n/sock" DUALGUARD_STATE="$tmp/$n/state" \
		DUALGUARD_RUNTIME="$tmp/$n/run" DUALGUARD_HOST_NETWORK=/proc/$$/ns/net "$@"
}
manage() { local n=$1; shift; (cd "$tmp" && on $n "$bin/dualguard-server" "$@"); }
start() { : >"$tmp/$1.log"; on $1 ip netns exec alone-$1 "$bin/dualguard-server" run 2>>"$tmp/$1.log" & server[$1]=$!; }
stop() { kill ${server[$1]}; wait ${server[$1]} || true; }
has() { grep -q "$2" "$tmp/$1.log"; }
known() { [[ $'\n'$(manage $1 user list) == *$'\n'$2$'\t'* ]]; }
add() { manage $1 user add $2 --address auto >/dev/null; }
key() { grep -E '^(PrivateKey|TunnelKey)' "$tmp/$1/server.conf"; }
same() { [[ $(key 1) == $(key 2) && $(key 1 | wc -l) == 2 ]]; }
# What the running server uses, not only its file.
public() { ip netns exec alone-$1 wg show dg0 public-key 2>/dev/null || manage $1 config | sed -n 's/^TunnelKey = //p'; }
healthy() { manage $1 check | grep "No problems found"; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 60 -subj /CN=vpn -keyout "$tmp/tls.key" -out "$tmp/tls.pem" 2>/dev/null
for n in 1 2; do
	ip netns add alone-$n
	ip -n alone-$n link set lo up
	mkdir -p "$tmp/$n"
	cat >"$tmp/$n/local.conf" <<-CONF
		[Server]
		Endpoint = 203.0.113.1
		Address = 10.78.0.1/24
		APIListen = :8444
		APITLS = $tmp/tls.pem $tmp/tls.key
		[Peer]
		Listen = 127.0.78.$n:8446
		Address = 127.0.78.$((3 - n)):8446
	CONF
done

step "both start alone"
iptables -I "${drop[@]}"
start 1
start 2
for n in 1 2; do wait_for 50 "server $n does not start alone" has $n ready; done
! same || fail "the servers have met"
add 2 early

step "they meet, and the one without users takes over the keys"
iptables -D "${drop[@]}"
wait_for 20 "different keys" same
wait_for 10 "server 1 did not start again" has 1 "starting again"
for n in 1 2; do wait_for 15 "server $n has problems" healthy $n; known $n early || fail "the user is missing on server $n"; done
[[ $(public 1) == $(public 2) ]] || fail "a server still uses its old key"
kill -0 ${server[1]} || fail "the process has ended"
! has 2 "starting again" || fail "the server with the user was interrupted"
add 1 late
known 2 late || fail "a new user does not reach the other server"

step "a server loses its files and starts alone"
before=$(key 1)
stop 2
rm -rf "$tmp/2/server.conf" "$tmp/2/state" "$tmp/2/run"
iptables -I "${drop[@]}"
start 2
wait_for 50 "it does not start alone" has 2 ready
iptables -D "${drop[@]}"
wait_for 20 "different keys" same
[[ $(key 1) == "$before" ]] || fail "the server with the users has lost its keys"
for n in 1 2; do wait_for 15 "server $n has problems" healthy $n; known $n early && known $n late || fail "the users are gone on server $n"; done

step "both have users from before they met"
stop 2
rm -rf "$tmp/2/server.conf" "$tmp/2/state" "$tmp/2/run"
iptables -I "${drop[@]}"
start 2
wait_for 50 "it does not start alone" has 2 ready
add 2 stranger
iptables -D "${drop[@]}"
explained() { { manage $1 check || true; } | grep "Both servers were set up separately"; }
for n in 1 2; do wait_for 20 "server $n does not explain the conflict" explained $n; done
known 1 early && ! known 1 stranger && known 2 stranger || fail "a server has lost its users"
stop 2
rm "$tmp/2/server.conf" # what the explanation says
start 2
wait_for 10 "it does not start" has 2 ready
for n in 1 2; do wait_for 15 "server $n has problems" healthy $n; known $n early || fail "the user is missing on server $n"; done
step "passed"
