#!/bin/bash
# End-to-end test in network namespaces: client -- server -- lan.
# Run as root: test/e2e.sh [BINDIR]. DUALGUARD_USERSPACE=1 selects wireguard-go.
# QUICK=1 skips the part that waits for the next WireGuard handshake.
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
	for ns in e2e-client e2e-server e2e-lan; do ip netns del $ns 2>/dev/null || true; done
	rm -rf "$tmp" /etc/netns/e2e-client /etc/dualguard/profiles/e2e.dgconf
	if [[ -f $tmp/commands.conf ]]; then cat "$tmp/commands.conf" >/etc/dualguard/commands.conf; fi
	exit $status
}
trap cleanup EXIT

step() { echo "== $*"; }
fail() { echo "FAILED: $*"; exit 1; }
in_client() { ip netns exec e2e-client "$@"; }
in_server() { ip netns exec e2e-server "$@"; }
refused() { # CODE MESSAGE
	local out
	if out=$("$bin/dualguard" up e2e --code "$1" 2>&1); then fail "login with $1 succeeded"; fi
	[[ $out == *"$2"* ]] || fail "expected \"$2\", got: $out"
}
reach6() { in_client ping -6 -c 2 -i 0.2 -W 1 fd50::2 >/dev/null; }
reach() { in_client ping -c 2 -i 0.2 -W 1 192.168.50.2 >/dev/null; }
code() {
	python3 -I - "$(sed -n 's/^TOTP = //p' "$DUALGUARD_CONFIG")" "${1:-0}" <<-'PY'
	import base64, hashlib, hmac, struct, sys, time
	key = base64.b32decode(sys.argv[1])
	mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY
}

step "network"
for ns in e2e-client e2e-server e2e-lan; do
	ip netns add $ns
	ip -n $ns link set lo up
done
ip link add c0 netns e2e-client type veth peer name s0 netns e2e-server
ip link add s1 netns e2e-server type veth peer name l0 netns e2e-lan
ip -n e2e-client addr add 203.0.113.2/24 dev c0
ip -n e2e-client link set c0 up
ip -n e2e-client route add default via 203.0.113.1
ip -n e2e-server addr add 203.0.113.1/24 dev s0
ip -n e2e-server link set s0 up
ip -n e2e-server addr add 192.168.50.1/24 dev s1
ip -n e2e-server link set s1 up
ip -n e2e-lan addr add 192.168.50.2/24 dev l0
ip -n e2e-lan link set l0 up
ip -n e2e-server addr add fd50::1/64 dev s1 nodad
ip -n e2e-lan addr add fd50::2/64 dev l0 nodad # no route to the VPN, so this needs NAT
ip -n e2e-lan route add 10.99.0.0/24 via 192.168.50.1 # no route to 203.0.113.0/24
in_server sysctl -qw net.ipv4.ip_forward=1
in_server sysctl -qw net.ipv6.conf.all.forwarding=1
in_server iptables -P FORWARD DROP # like Docker
in_server ip6tables -P FORWARD DROP

step "server"
"$bin/dualguard-server" init --endpoint 203.0.113.1 >/dev/null
sed -i 's/^SessionLifetime = .*/&\nKeyRenewal = 10s\nClientCommands = yes\nClientMetric = 100/; s/^#Post/Post/; s/eth0/s1/g' "$DUALGUARD_CONFIG"
(cd "$tmp" && "$bin/dualguard-server" user add e2e --address auto >/dev/null)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=e2e \
	-addext subjectAltName=IP:203.0.113.1 -keyout "$tmp/api.key" -out "$tmp/api.pem" 2>/dev/null
cat >"$tmp/local.conf" <<-CONF
	[Server]
	APIListen = 203.0.113.1:8444
	APITLS = $tmp/api.pem $tmp/api.key
CONF
token=$("$bin/dualguard-server" token add tool 2>/dev/null)
sync_token=$("$bin/dualguard-server" token add standby --sync 2>/dev/null)
start_server() {
	ip netns exec e2e-server "$bin/dualguard-server" run 2>>"$tmp/server.log" & server=$!
	pids+=($server)
	for i in {1..50}; do [[ -S $DUALGUARD_SOCKET ]] && break; sleep 0.1; done
}
start_server

step "client"
ip netns exec e2e-client "$bin/dualguard" service 2>"$tmp/client.log" & pids+=($!)
for i in {1..50}; do grep -q ready "$tmp/client.log" && break; sleep 0.1; done
"$bin/dualguard" import "$tmp/e2e.dgconf"
reach && fail "lan is reachable without the VPN"

step "profiles can be changed"
EDITOR="sed -i s/^Name.*/Name=renamed/" "$bin/dualguard" edit e2e
EDITOR="sed -i s/^Name.*/Name=e2e/" "$bin/dualguard" edit renamed

step "commands of the administrator"
if EDITOR="sed -i s/^#Routes.*/PostUp=true/" "$bin/dualguard" edit e2e 2>"$tmp/out"; then fail "a profile with a command was accepted"; fi
grep -q "commands.conf" "$tmp/out" || fail "the error does not name the file"
cp /etc/dualguard/commands.conf "$tmp/commands.conf"
cat >/etc/dualguard/commands.conf <<-CONF
	[e2e]
	PreUp = ip link show %i 2>/dev/null || echo PreUp >>$tmp/commands
	PostUp = ping -c 1 -W 2 192.168.50.2 && echo PostUp %i >>$tmp/commands
	PreDown = ping -c 1 -W 2 192.168.50.2 && echo PreDown >>$tmp/commands
	PostDown = ip link show %i 2>/dev/null || echo PostDown >>$tmp/commands
CONF
ran() { [[ $(tr '\n' ' ' <"$tmp/commands") == "$1 " ]] || fail "commands: $(cat "$tmp/commands")"; }

step "wrong code is refused"
refused 000000 "code is wrong"
in_client ip link show dg1 &>/dev/null && fail "interface exists after a refused login"
[[ ! -e $tmp/commands ]] || fail "commands ran without a login"

step "right code connects"
ip netns exec e2e-client timeout 60 tcpdump -U -i c0 -nn -w "$tmp/dump.pcap" udp 2>/dev/null & pids+=($!)
sleep 1
used=$(code)
"$bin/dualguard" up e2e --code "$used"
reach || fail "lan is not reachable"
reach6 || fail "lan is not reachable with IPv6"
ran "PreUp PostUp dg1"
in_server "$bin/dualguard-server" status

step "the running configuration"
in_server "$bin/dualguard-server" config | tee "$tmp/shown"
grep -qx "APIListen = 203.0.113.1:8444" "$tmp/shown" || fail "the local settings are missing"
grep -E "^(PrivateKey|PresharedKey|TOTP|Hash) = " "$tmp/shown" | grep -v "(hidden)$" && fail "a secret is not hidden"
grep -qxF "$(grep -m1 ^PrivateKey "$DUALGUARD_CONFIG")" <<<"$(in_server "$bin/dualguard-server" config --secrets)" || fail "the key is missing"

step "German texts"
german() { LC_ALL=de_DE.UTF-8 "$bin/dualguard" "$@" 2>&1 | tee "$tmp/german"; }
german status
grep -q "Zustand: *verbunden" "$tmp/german" || fail "the status is not German"
german remove nobody || true
grep -q 'es gibt kein Profil' "$tmp/german" || fail "the error is not German"
EDITOR=cat german edit e2e >/dev/null
grep -q "# Diese Zeilen ersetzen" "$tmp/german" || fail "the comments are not German"
"$bin/dualguard" status | grep "State: *connected" || fail "the status is not English"

step "everything goes through the tunnel, except for the tunnel itself"
grep -q "dev dg1" <<<"$(in_client ip route get 8.8.8.8)" || fail "default route"
grep -q "dev dg1" <<<"$(in_client ip route get 2606:4700::1)" || fail "default route for IPv6"
grep -q "dev c0" <<<"$(in_client ip route get 203.0.113.1 mark 0x77673266)" || fail "endpoint route"

step "only standard WireGuard messages on the wire"
sleep 1
tcpdump -nn -r "$tmp/dump.pcap" 2>/dev/null | grep -E '\.(51820|51821)' |
	sed -E 's/.*length ([0-9]+).*/\1/' | sort -n | uniq -c
python3 -I - "$tmp/dump.pcap" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
pos, seen = 24, set()
while pos + 16 <= len(data):
    size = struct.unpack("<I", data[pos + 8:pos + 12])[0]
    payload = data[pos + 16:pos + 16 + size][42:]
    pos += 16 + size
    kind = struct.unpack("<I", payload[:4])[0]
    assert kind in (1, 2, 4), kind
    assert kind != 1 or len(payload) == 148
    assert kind != 2 or len(payload) == 92
    assert kind != 4 or len(payload) % 16 == 0
    seen.add(kind)
assert seen == {1, 2, 4}, seen
PY

step "a code works only once"
"$bin/dualguard" down
reach && fail "lan is reachable after disconnecting"
ran "PreUp PostUp dg1 PreDown PostDown"
cat "$tmp/commands.conf" >/etc/dualguard/commands.conf
grep -q 0x77673266 <<<"$(in_client ip rule)" && fail "routing rules are left over"
sleep 1
grep -q "e2e .*-  *-" <<<"$(in_server "$bin/dualguard-server" status)" || fail "session is left over"
refused "$used" "already used"

step "keys are renewed and traffic continues"
"$bin/dualguard" up e2e --code "$(code 1)" >/dev/null
if [[ -z ${QUICK:-} ]]; then
	in_client ping -i 0.5 -w 140 192.168.50.2 >"$tmp/ping.log" & ping=$!
	sleep 135
	"$bin/dualguard" status | grep -E "State|handshake"
	wait $ping || true
	tail -2 "$tmp/ping.log"
	grep -q " 0% packet loss" "$tmp/ping.log" || fail "packets were lost"
	grep -q "renewing the key" "$tmp/client.log" && fail "renewal failed"
fi

step "sessions survive a restart of the server"
for signal in TERM KILL; do
	in_client ping -i 0.1 -w 14 192.168.50.2 >"$tmp/ping.log" & ping=$!
	sleep 1
	kill -$signal $server; wait $server || true
	rm -f "$DUALGUARD_SOCKET"
	# rules of a killed server stay
	[[ $signal == KILL ]] && { in_server iptables -F FORWARD; in_server ip6tables -F FORWARD; }
	start_server
	wait $ping || true
	received=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' "$tmp/ping.log")
	tail -2 "$tmp/ping.log" | head -1
	((received > 100)) || fail "the connection was interrupted for too long after $signal"
	grep -q "State: *connected" <<<"$("$bin/dualguard" status)" || fail "the client noticed the restart"
done
grep -qx 2 <<<"$(grep -c "resumed 1 sessions" "$tmp/server.log")" || fail "no session was resumed"
sleep 11 # the client renews its key with the new server
reach || fail "lan is not reachable after a renewal with the new server"
grep "renewing the key" "$tmp/client.log" && echo "(a renewal had to be repeated)"

noticed() { # SECONDS MESSAGE
	local start=$SECONDS
	until "$bin/dualguard" status >"$tmp/status"; grep -q "State: *login required" "$tmp/status"; do
		((SECONDS - start < $1)) || { cat "$tmp/status"; fail "the client did not notice the end of its session in $1 seconds"; }
		sleep 0.2
	done
	grep -q "$2" "$tmp/status" || { cat "$tmp/status"; fail "expected \"$2\""; }
	echo "noticed after about $((SECONDS - start)) s"
}

step "kicked users are out, and their client knows at once"
grep -q "Ended the session of e2e" <<<"$(in_server "$bin/dualguard-server" kick e2e)" || fail "no confirmation"
noticed 3 "the administrator has ended the session"
reach && fail "lan is reachable after kick"

step "the client also notices if the message is lost"
"$bin/dualguard" up e2e --code "$(code 1)" >/dev/null || { sleep 31; "$bin/dualguard" up e2e --code "$(code 1)" >/dev/null; }
sleep 1
in_server iptables -I OUTPUT -o dg0 -j DROP
in_server "$bin/dualguard-server" kick e2e
noticed 50 "the session has ended"
in_server iptables -D OUTPUT -o dg0 -j DROP

step "removed users cannot log in"
in_server "$bin/dualguard-server" user remove e2e
refused 123456 "does not respond"

step "users are managed through the REST API"
api() { # TOKEN METHOD PATH [BODY]
	in_client curl --noproxy '*' -sS --cacert "$tmp/api.pem" -w '\n%{http_code}\n' -X "$2" -H "Authorization: Bearer $1" "https://203.0.113.1:8444/v1/$3" ${4:+-d "$4"}
}
expect() { [[ $(tail -1 <<<"$2") == "$1" ]] || fail "expected $1, got: $2"; }
expect 401 "$(api wrong GET users)"
expect 403 "$(api "$token" GET sync)"
expect 403 "$(api "$sync_token" GET users)"
expect 400 "$(api "$token" POST users '{"name": "../x", "addresses": "auto"}')"
expect 400 "$(api "$token" POST users '{"name": "x", "addresses": ["8.8.8.8"]}')"
created=$(api "$token" POST users '{"name": "e2e", "addresses": "auto"}')
expect 201 "$created"
expect 409 "$(api "$token" POST users '{"name": "e2e", "addresses": "auto"}')"
head -1 <<<"$created" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["profile"])' >"$tmp/api.dgconf"
"$bin/dualguard" remove e2e
"$bin/dualguard" import "$tmp/api.dgconf"
"$bin/dualguard" up e2e --code "$(code)" >/dev/null
reach || fail "lan is not reachable as a user of the API"
[[ $(api "$token" GET users/e2e) == *'"connected":true'* ]] || fail "the API does not show the connection"
expect 204 "$(api "$token" DELETE users/e2e/session)"
noticed 3 "the administrator has ended the session"
reach && fail "lan is reachable after the API ended the session"
old=$(code)
expect 200 "$(api "$token" POST users/e2e/totp)"
refused "$old" "code is wrong"
expect 409 "$(api "$token" POST users/e2e/passkey-link)" # no WebURL

step "a reset replaces all credentials"
"$bin/dualguard" up e2e --code "$(code)" >/dev/null
reach || fail "lan is not reachable before the reset"
reset=$(api "$token" POST users/e2e/reset)
expect 200 "$reset"
noticed 3 "the administrator has ended the session"
reach && fail "lan is reachable after the reset"
refused "$(code)" "does not respond" # the old profile with the new secret
head -1 <<<"$reset" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["profile"])' >"$tmp/reset.dgconf"
"$bin/dualguard" remove e2e
"$bin/dualguard" import "$tmp/reset.dgconf"
"$bin/dualguard" up e2e --code "$(code)" >/dev/null
reach || fail "lan is not reachable with the new profile"
before=$(cat "$DUALGUARD_CONFIG")
(cd "$tmp" && "$bin/dualguard-server" user reset e2e >/dev/null 2>&1) && fail "an existing profile was replaced"
[[ $(cat "$DUALGUARD_CONFIG") == "$before" ]] || fail "a refused reset has changed something"
grep -q otpauth: <<<"$("$bin/dualguard-server" user reset e2e --out "$tmp/cli.dgconf")" || fail "no new secret"
reach && fail "lan is reachable after the reset on the command line"
"$bin/dualguard" remove e2e
"$bin/dualguard" import "$tmp/cli.dgconf"

step "a standby server takes over"
mkdir "$tmp/standby"
cat >"$tmp/standby/local.conf" <<-CONF
	[Sync]
	From = https://203.0.113.1:8444
	Token = $sync_token
CONF
standby() {
	in_server env SSL_CERT_FILE="$tmp/api.pem" NO_PROXY='*' DUALGUARD_CONFIG="$tmp/standby/server.conf" \
		DUALGUARD_STATE="$tmp/standby/state" DUALGUARD_RUNTIME="$tmp/standby/run" DUALGUARD_SOCKET="$tmp/standby/socket" "$bin/dualguard-server" "$@"
}
standby sync | grep "Copied 1 users"
[[ -z $(standby sync) ]] || fail "copied although nothing changed"
cmp "$DUALGUARD_CONFIG" "$tmp/standby/server.conf"
kill $server; wait $server || true
[[ $(in_server iptables -S FORWARD) == "-P FORWARD DROP" ]] || fail "PostDown left rules behind"
[[ $(in_server ip6tables -S FORWARD) == "-P FORWARD DROP" ]] || fail "PostDown left rules for IPv6 behind"
standby run 2>"$tmp/standby.log" & pids+=($!)
for i in {1..50}; do [[ -S $tmp/standby/socket ]] && break; sleep 0.1; done
"$bin/dualguard" up e2e --code "$(code)" >/dev/null
reach || fail "lan is not reachable through the standby server"
standby sync | grep "server is running here"
standby status

step "passed"
