#!/bin/bash
# The app for Android with two tunnels at once in a running emulator, against two real
# servers that both give it the same address.
# Usage: test/android.sh APK [BINDIR]. Needs adb and sudo.
set -euo pipefail
apk=$1 bin=$(realpath "${2:-bin}") here=$(dirname "$(realpath "$0")")
app=io.github.majesgit.dualguard.prototype activity=io.github.majesgit.dualguard.MainActivity
tmp=$(mktemp -d)
cleanup() {
	status=$?
	adb logcat -d -v time >"$tmp/logcat" || true
	if ((status)); then
		grep -aE -A 30 "FATAL EXCEPTION|WATCHDOG|F/libc|F/DEBUG" "$tmp/everything" | head -200 || true
		grep -E "$phone_log" "$tmp/logcat" | tail -150 || true
		adb shell "ip addr; ip rule; ip route show table all" | tail -100 || true
		for s in a b; do echo "--- server $s"; sudo cat "$tmp/$s/log" "$tmp/$s/dns" || true; done
	fi
	adb uninstall $app >/dev/null || true
	for s in a b; do
		sudo ip netns pids an-$s 2>/dev/null | xargs -r sudo kill || true
		sudo ip netns del an-$s || true
	done
	kill $log || true
	sudo rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT
# Android loses its own log when it crashes as a whole.
(
	trap 'kill $!; exit' TERM
	while :; do adb logcat -v time -T 1 & wait $! || true; sleep 1; done
) >"$tmp/everything" 2>&1 & log=$!

step() { echo "== $*"; }
phone_log='DualGuard|GoLog|AndroidRuntime|Vpn|Destroyed .* sockets on'
fail() { echo "FAILED: $*"; exit 1; }
server() { # NAME COMMAND...
	local d=$tmp/$1 ns=an-$1
	shift
	sudo ip netns exec "$ns" env DUALGUARD_CONFIG="$d/conf" DUALGUARD_SOCKET="$d/sock" DUALGUARD_STATE="$d/state" \
		DUALGUARD_RUNTIME="$d/run" "$bin/dualguard-server" "$@"
}
phone() { timeout 30 adb shell "$@" </dev/null | tr -d '\r'; }
start() { phone am start -n $app/$activity "$@" >/dev/null; }
# web HOST: what the web server there answers to a program on the phone
web() { phone "echo x | toybox nc -w 5 $1 80" 2>&1 || true; }
# address NAME: what the phone finds in the DNS
address() { phone "ping -c 1 -W 1 $1" 2>&1 | sed -n '1s/^PING [^(]*(\([0-9.]*\)).*/\1/p' || true; }
pings() { # ADDRESS. Shows when the emulator loses a packet, but only a repeated loss is an error.
	local out
	for _ in {1..3}; do
		out=$(phone "ping -c 2 -W 2 $1" 2>&1) || true
		grep -q "2 received" <<<"$out" && return
		echo "$out"
	done
	return 1
}
expect() { # WANTED COMMAND...
	local want=$1 got=
	shift
	for _ in {1..10}; do
		got=$("$@")
		if [[ $got == "$want" ]]; then echo "   $*: $got"; return; fi
		sleep 1
	done
	fail "$*: '$got' instead of '$want'"
}
logged() { # TEXT
	for _ in {1..30}; do grep -qF "$1" <<<"$(adb logcat -d -s DualGuard)" && return; sleep 1; done
	fail "the app does not report: $1"
}

step "two servers with a network each, and the same address for the phone"
n=0
for s in a b; do
	n=$((n + 1))
	mkdir "$tmp/$s"
	sudo ip netns add an-$s
	sudo ip link add an-$s type veth peer name w0 netns an-$s
	sudo ip addr add 203.0.113.$((n * 8 + 1))/29 dev an-$s
	sudo ip link set an-$s up
	sudo ip -n an-$s addr add 203.0.113.$((n * 8 + 2))/29 dev w0
	sudo ip -n an-$s addr add 10.$n.0.53/32 dev lo
	for d in lo w0; do sudo ip -n an-$s link set $d up; done
	sudo ip -n an-$s route add default via 203.0.113.$((n * 8 + 1))
	server $s init --endpoint 203.0.113.$((n * 8 + 2)) --address 10.99.0.1/24 --routes 10.$n.0.0/24 >/dev/null
	sudo sed -i "s|^\[Server\]$|&\nBasicDNS = 10.$n.0.53\nBasicDNSDomains = $s.example|" "$tmp/$s/conf"
	server $s run 2>"$tmp/$s/log" &
	sudo ip netns exec an-$s python3 -I "$here/android.py" $s 10.$n.0.53 >"$tmp/$s/dns" 2>&1 &
	for _ in {1..50}; do sudo test -S "$tmp/$s/sock" && break; sleep 0.1; done
done
server a user add phone-a --address auto --basic --code --out "$tmp/a/phone" >/dev/null
server b user add phone-b --address auto --basic --out "$tmp/b/phone" >/dev/null

step "the phone has a network"
for _ in {1..60}; do grep -q "1 received" <<<"$(phone "ping -c 1 -W 1 203.0.113.10")" && break; sleep 1; done
grep -q "1 received" <<<"$(phone "ping -c 1 -W 1 203.0.113.10")" || fail "the phone does not reach server a"

step "install the app, import a one-time code and a profile"
adb logcat -c || true
adb install -r "$apk" >/dev/null
phone appops set $app ACTIVATE_VPN allow
for s in a b; do
	start --es import "$(sudo base64 -w0 "$tmp/$s/phone")"
	logged "imported phone-$s"
done
sudo grep -q "^ImportUntil = " "$tmp/a/conf" && fail "the code is still valid"

step "one tunnel"
start --es connect phone-a
logged "connected phone-a"
expect "a sees 10.99.0.2" web 10.1.0.53
expect 10.1.0.53 address www.a.example
[[ -z $(address www.b.example) ]] || fail "b.example has an address without the tunnel"

step "a connection through the first tunnel, which has to survive what follows"
# The last sleep is for nc, which does not wait for an answer after the end of its input.
timeout 120 adb shell "(echo before; sleep 25; echo after; sleep 2) | (toybox nc 10.1.0.53 7; log -t DualGuard nc has ended)" >"$tmp/echo" 2>&1 </dev/null & echo=$!
sleep 2

step "the second tunnel beside it"
start --es connect phone-b
logged "connected phone-b"
expect "b sees 10.99.0.2" web 10.2.0.53
expect "a sees 10.99.0.2" web 10.1.0.53
pings 10.1.0.53 || fail "no ping through the first tunnel"
pings 10.2.0.53 || fail "no ping through the second tunnel"

step "each DNS server gets only the names in its domain"
expect 10.1.0.53 address mail.a.example
expect 10.2.0.53 address mail.b.example
expect "b sees 10.99.0.2" web intern.b.example
expect 10.2.0.53 address large.b.example
grep -q "dns: large.b.example TCP" "$tmp/b/dns" || fail "no query with TCP"
outside=$(address github.com)
[[ -n $outside && $outside != 10.* ]] || fail "github.com: '$outside'"
echo "   address github.com: $outside"
grep -v "a\.example " "$tmp/a/dns" | grep "^dns:" && fail "server a got other names"
grep -v "b\.example " "$tmp/b/dns" | grep "^dns:" && fail "server b got other names"

step "the second tunnel ends, the first one goes on"
start --es disconnect phone-b
logged "disconnected phone-b"
[[ $(web 10.2.0.53) != "b sees"* ]] || fail "the second network is still reachable"
expect "a sees 10.99.0.2" web 10.1.0.53
wait $echo || true
[[ $(tr -d '\r' <"$tmp/echo") == $'before\nafter' ]] || fail "the connection did not survive: $(cat "$tmp/echo")"
echo "   the connection from before is still there"

step "without a tunnel, nothing is left"
start --es disconnect phone-a
logged "disconnected phone-a"
sleep 2
grep -q "198.18.53.1" <<<"$(phone ip addr)" && fail "the interface is still there"
grep -q "FATAL EXCEPTION" <<<"$(adb logcat -d)" && fail "the app has crashed"
step "passed"
