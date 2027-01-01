#!/bin/bash
# Tests two servers that serve the same users, like the two nodes of an SSR.
# Both have the same address, and a route decides which one the client reaches.
# Run as root: test/pair.sh [BINDIR]. With NODE_PATH for playwright and CHROME,
# it also logs in with a passkey while the browser reaches the other server.
# BINDIR also has the programs from test/biometric.
# DUALGUARD_USERSPACE=1 selects wireguard-go.
set -euo pipefail

here=$(dirname "$(realpath "$0")")
bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
declare -A server

cleanup() {
	status=$?
	if ((status)); then for log in 1 2 client; do echo "--- $log"; cat "$tmp/$log.log" || true; done; fi
	kill $(jobs -p) 2>/dev/null || true
	wait || true
	for ns in pair-client pair-1 pair-2; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp" /etc/dualguard/profiles/pair.dgconf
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
client() { ip netns exec pair-client "$@"; }
on() { # NUMBER COMMAND... with the files of this server
	local n=$1
	shift
	exec env DUALGUARD_CONFIG="$tmp/$n/server.conf" DUALGUARD_SOCKET="$tmp/$n/sock" DUALGUARD_STATE="$tmp/$n/state" \
		DUALGUARD_RUNTIME="$tmp/$n/run" DUALGUARD_HOST_NETWORK=/proc/$$/ns/net "$@"
}
manage() { local n=$1; shift; (cd "$tmp" && on $n "$bin/dualguard-server" "$@"); }
start() { on $1 ip netns exec pair-$1 "$bin/dualguard-server" run 2>>"$tmp/$1.log" & server[$1]=$!; }
stop() { kill -$2 ${server[$1]}; wait ${server[$1]} || true; }
# A failed node. Without the process alone, WireGuard in the kernel goes on, and
# its handshakes keep the client from starting one with the other server.
crash() { stop $1 KILL; ip -n pair-$1 link del dg0 2>/dev/null || true; }
has() { grep -q "$2" "$tmp/$1.log"; }
reach() { client ping -c 1 -W 1 10.77.0.1; }
use() { client ip route replace 203.0.113.1 dev c$1 src 203.0.113.9; }
logged_in() { [[ $(manage $1 status --json) == *'"Name":"'$2'"'*'"LoggedIn":true'* ]]; }
logged_out() { ! logged_in $1 $2; }
known() { [[ $'\n'$(manage $1 user list) == *$'\n'$2$'\t'* ]]; }
unknown() { ! known $1 $2; }
code() {
	python3 -I - "$(sed -n '/^Name = pair$/,/^TOTP/s/^TOTP = //p' "$tmp/1/server.conf")" "${1:-0}" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time
	key = base64.b32decode(sys.argv[1])
	mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}
certificate() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=vpn -keyout "$1.key" -out "$1.pem" 2>/dev/null
}

ip netns add pair-client
client ip link set lo up
certificate "$tmp/tls"
certificate "$tmp/other"
for n in 1 2; do
	ip netns add pair-$n
	ip link add c$n netns pair-client type veth peer name s$n netns pair-$n
	ip -n pair-$n link set lo up
	ip -n pair-$n link set s$n up
	ip -n pair-$n addr add 203.0.113.1/32 dev s$n
	ip -n pair-$n addr add 198.51.100.$n/32 dev s$n
	ip -n pair-$n route add 203.0.113.9 dev s$n
	client ip link set c$n up
	client ip route add 198.51.100.$n dev c$n
	mkdir -p "$tmp/$n"
	cp "$tmp/tls.pem" "$tmp/tls.key" "$tmp/$n/"
	# The servers reach each other outside of their namespaces.
	cat >"$tmp/$n/local.conf" <<-CONF
		[Server]
		Endpoint = 203.0.113.1
		Address = 10.77.0.1/24
		Routes = 10.77.0.0/24
		KeyRenewal = 10s
		WebURL = http://localhost:18080
		WebListen = :18080
		WebTLS = off
		APIListen = :8444
		APITLS = $tmp/$n/tls.pem $tmp/$n/tls.key
		[Peer]
		Listen = 127.0.77.$n:8446
		Address = 127.0.77.$((3 - n)):8446
	CONF
done
client ip addr add 203.0.113.9/32 dev c1
use 1

step "the first one waits, because the other one may have keys"
start 1
wait_for 5 "no explanation" has 1 "waiting for the other server"
[[ ! -e $tmp/1/server.conf ]] || fail "it has made new keys alone"
start 2
for n in 1 2; do wait_for 10 "server $n does not start" has $n ready; done
key() { grep -E '^(PrivateKey|TunnelKey)' "$tmp/$1/server.conf"; }
[[ $(key 1) == $(key 2) && $(key 1 | wc -l) == 2 ]] || fail "different keys"

step "users"
manage 1 user add pair --address auto >/dev/null
known 2 pair || fail "a new user is missing on the other server"
manage 2 user add second --address auto >/dev/null
known 1 second || fail "a new user is missing on the first server"
manage 1 user add phone --address auto --wireguard >/dev/null
manage 2 user remove second >/dev/null
unknown 1 second || fail "a removed user is still there"
token=$(manage 2 token add tool 2>/dev/null)
api() { client curl -ksS --noproxy '*' -H "Authorization: Bearer $token" "$@"; }
grep -q totp_url <<<"$(api -X POST https://198.51.100.1:8444/v1/users -d '{"name": "api", "addresses": "auto"}')" || fail "API"
grep -q '"name":"api"' <<<"$(api https://198.51.100.2:8444/v1/users/api)" || fail "the user is missing in the API of the other server"

step "login"
ip netns exec pair-client "$bin/dualguard" service 2>"$tmp/client.log" &
wait_for 5 "client" grep -q ready "$tmp/client.log"
"$bin/dualguard" import "$tmp/pair.dgconf" >/dev/null
used=$(code)
"$bin/dualguard" up pair --code "$used" >/dev/null
reach >/dev/null || fail "not reachable"
wait_for 5 "the other server does not know the session" logged_in 2 pair
wait_for 12 "the other server does not know the traffic" bash -c "$(declare -f on manage); tmp=$tmp bin=$bin; [[ \$(manage 2 status) == *203.0.113.9:* ]]"

step "the client reaches the other server, but both run"
# WireGuard notices after 15 s that nobody answers, and a lost handshake costs
# another 20 s or so. Around 40 s are normal.
use 2
moved=$SECONDS
wait_for 90 "no connection through the other server" reach
echo "   connected again after $((SECONDS - moved)) s, without a login"
use 1
wait_for 90 "no way back" reach

step "the server fails"
crash 1
use 2
failed=$SECONDS
wait_for 90 "no connection through the other server" reach
echo "   connected again after $((SECONDS - failed)) s, without a login"
sleep 12 # one renewal of the key
reach >/dev/null || fail "not reachable after a renewal"
[[ $("$bin/dualguard" status) == *" connected"* ]] || fail "the session is gone"

step "changes while it is away"
manage 2 user add alone --address auto >/dev/null
manage 2 user remove api >/dev/null
rm -rf "$tmp/1/run" # like a reboot
: >"$tmp/1.log"
start 1
wait_for 10 "it does not start again" has 1 ready
known 1 alone || fail "a new user is missing after the restart"
unknown 1 api || fail "a removed user came back"
wait_for 5 "the session is missing after the restart" logged_in 1 pair
use 1
wait_for 90 "no way back" reach

step "the answer to a renewal gets lost, and the server fails"
keys() { grep -o '"PresharedKey":[^]]*' "$tmp/1/run/sessions.json"; }
# The answers are the only data from the server inside the tunnel.
ip netns exec pair-1 iptables -I OUTPUT -o dg0 -p tcp --tcp-flags PSH PSH -j DROP
before=$(keys)
renewed() { [[ $(keys) != "$before" ]]; }
wait_for 30 "no renewal" renewed
sleep 1 # until the other server knows
crash 1
use 2
wait_for 90 "no connection with the previous key" reach
ip netns exec pair-1 iptables -D OUTPUT -o dg0 -p tcp --tcp-flags PSH PSH -j DROP
: >"$tmp/1.log"
start 1
wait_for 10 "it does not start again" has 1 ready
use 1
wait_for 90 "no way back" reach

step "a code works on one server only, and a session ends on both"
"$bin/dualguard" down
wait_for 5 "the session does not end" logged_out 2 pair
use 2
if out=$("$bin/dualguard" up pair --code "$used" 2>&1); then fail "a used code works on the other server"; fi
sleep $((31 - $(date +%s) % 30))
"$bin/dualguard" up pair --code "$(code 1)" >/dev/null
wait_for 5 "the session is missing" logged_in 1 pair

step "biometrics, added on one server and used on the other"
register() { "$bin/biometric" "$tmp/biometric" register "$(code)"; }
wait_for 70 "the key is refused" register # the first new code
for n in 1 2; do wait_for 5 "the key is missing on server $n" grep -q public_key "$tmp/$n/state/biometrics.json"; done
manage 1 kick pair
wait_for 5 "the session does not end on the other server" logged_out 2 pair
ended() { "$bin/dualguard" status | grep "State: *login required"; }
wait_for 5 "the client on the other server does not notice" ended
use 1
"$bin/biometric" "$tmp/biometric" up pair
wait_for 5 "the session is missing" logged_in 2 pair
[[ $(manage 1 user biometrics pair) == *touch_id*"Test Mac"* ]] || fail "the key is not in the list"
"$bin/dualguard" down
wait_for 5 "the session does not end" logged_out 2 pair
use 2

if [[ -n ${NODE_PATH:-} ]]; then
	step "passkey, the browser reaches the other server"
	client python3 -I "$here/forward.py" 18080 198.51.100.1 &
	link=$(manage 2 user passkey pair | grep -o 'http\S*')
	client env PATH="$PATH" "$(command -v node)" "$here/pair.js" "$link" "$bin/dualguard"
	for n in 1 2; do wait_for 5 "the passkey is missing on server $n" grep -q publicKey "$tmp/$n/state/passkeys.json"; done
fi

step "a new server gets everything"
stop 1 TERM
rm -rf "$tmp/1/server.conf" "$tmp/1/state" "$tmp/1/run"
: >"$tmp/1.log"
start 1
wait_for 10 "it does not start" has 1 ready
known 1 pair && known 2 pair || fail "users are missing"
[[ $(key 1) == $(key 2) ]] || fail "different keys"
for n in 1 2; do grep -q public_key "$tmp/$n/state/biometrics.json" || fail "server $n has lost the biometric key"; done
[[ -z ${NODE_PATH:-} ]] || for n in 1 2; do grep -q publicKey "$tmp/$n/state/passkeys.json" || fail "server $n has lost the passkey"; done

step "a reset on one server makes everything invalid on both"
"$bin/dualguard" down || true
"$bin/biometric" "$tmp/biometric" up pair
reach >/dev/null || fail "not reachable"
wait_for 5 "the session is missing" logged_in 1 pair
manage 1 user reset pair --out reset.dgconf >/dev/null
for n in 1 2; do
	logged_out $n pair || fail "the session continues on server $n"
	! grep -q public_key "$tmp/$n/state/biometrics.json" || fail "server $n still has the biometric key"
	! grep -qs publicKey "$tmp/$n/state/passkeys.json" || fail "server $n still has the passkey"
done
! reach || fail "still reachable after the reset"
"$bin/dualguard" down || true
for n in 1 2; do
	use $n
	if "$bin/dualguard" up pair --code "$(code)" >/dev/null 2>&1; then fail "the old profile works on server $n"; fi
done
"$bin/dualguard" remove pair
mv "$tmp/reset.dgconf" "$tmp/pair.dgconf"
"$bin/dualguard" import "$tmp/pair.dgconf" >/dev/null
if "$bin/biometric" "$tmp/biometric" up pair 2>/dev/null; then fail "the old biometric key works with the new profile"; fi
"$bin/dualguard" up pair --code "$(code)" >/dev/null
reach >/dev/null || fail "not reachable with the new profile"

step "a biometric key is removed on both"
wait_for 70 "the key is refused" register
wait_for 5 "the key is missing" grep -q public_key "$tmp/1/state/biometrics.json"
manage 1 user biometrics pair --remove all
wait_for 5 "the removed key is still on the other server" bash -c "! grep -q public_key '$tmp/2/state/biometrics.json'"

step "a different certificate"
stop 1 TERM
cp "$tmp/other.pem" "$tmp/1/tls.pem"
cp "$tmp/other.key" "$tmp/1/tls.key"
: >"$tmp/1.log"
start 1
wait_for 10 "it does not start alone" has 1 ready
wait_for 10 "no explanation" has 1 "both need the same"
manage 1 user add stranger --address auto >/dev/null
sleep 6
unknown 2 stranger || fail "a server without the key can change users"
step "passed"
