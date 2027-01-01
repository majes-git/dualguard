#!/bin/bash
# Logs in on Linux with a security key in software, which looks to the system like
# a real one on USB. Needs the module uhid.
# Run as root: test/securitykey.sh [BINDIR]. BINDIR also has the programs from
# test/server and test/virtualkey.
set -euo pipefail
export LC_ALL=C # the texts of the client depend on the language
bin=$(realpath "${1:-bin}")
tmp=$(mktemp -d)
export DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/none
pids=()
client=$bin/dualguard

cleanup() {
	status=$?
	((!status)) || cat "$tmp/log"
	"$client" down >/dev/null 2>&1 || true
	"$client" remove key >/dev/null 2>&1 || true
	for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
	wait || true
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT
fail() { echo "FAILED: $*"; exit 1; }
refused() { # TEXT COMMAND...
	local text=$1 out
	shift
	if out=$("$@" 2>&1); then fail "this should not work: $*"; fi
	grep -q "$text" <<<"$out" || fail "$* says: $out"
}
code() { "$bin/server" -config "$DUALGUARD_CONFIG" -code; }
up() { "$client" up key --security-key <<<"${1:-123456}"; }

"$bin/dualguard-server" init --endpoint 127.0.0.1 --routes 10.99.0.0/24 >/dev/null
(cd "$tmp" && "$bin/dualguard-server" user add key --address auto >/dev/null)
"$bin/server" -config "$DUALGUARD_CONFIG" 2>>"$tmp/log" & pids+=($!)
"$client" service 2>>"$tmp/log" & pids+=($!)
sleep 2
"$client" import "$tmp/key.dgconf"

refused "does not know this security key" up
"$client" up key --code "$(code)" >/dev/null
refused "security key" "$client" security-key --code 000000 # nothing is plugged in
plug() { "$bin/virtualkey" 2>>"$tmp/log" & pids+=($!); sleep 2; }
plug

add() { "$client" security-key --code "$(code)" <<<"${1:-123456}"; }
refused "PIN is wrong" add 654321
for i in {1..14}; do # until there is a new code
	out=$(add 2>&1) && break
	grep -qi "already" <<<"$out" && ((i < 14)) || fail "$out"
	sleep 5
done
echo "$out"
refused "already" add
"$client" down

refused "PIN is wrong" up 654321
up | grep "connected"
curl --noproxy '*' -sS --max-time 3 http://10.99.0.1/ | grep hello

echo "the user removes the key"
reset() { "$client" reset-2fa "$@"; }
refused "code is wrong" reset --code 000000
refused "PIN is wrong" reset --security-key <<<654321
reset --security-key <<<123456 | grep "Removed: security keys"
refused "nor a security key is set up" reset --security-key
"$client" down
refused "does not know this security key" up

echo "the program that the app on macOS uses"
helper() { "$client" security-key-helper <<<"$1" | tee /dev/stderr; }
[[ $(helper '{"action":"find"}') == '{"needs_pin":true}' ]] || fail "find"
grep -q '"wrong_pin":true' <<<"$(helper '{"action":"create","pin":"654321","profile":"key"}')" || fail "wrong PIN"
grep -q '"credential":.*"key":' <<<"$(helper '{"action":"create","pin":"123456","profile":"key"}' | tail -1)" || fail "create"
