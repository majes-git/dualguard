#!/bin/bash
# The app for Android with two tunnels at once in a running emulator, against two real
# servers that both give it the same address, a login with a code in the user interface, and
# connections on demand, also after a restart. Restarts the emulator twice.
# BINDIR has dualguard-server and androidkey (from test/androidkey).
# Usage: test/android.sh APK [BINDIR [DIRECTORY_FOR_SCREENSHOTS]]. Needs adb and sudo.
set -euo pipefail
apk=$1 bin=$(realpath "${2:-bin}") shots=${3:-} here=$(dirname "$(realpath "$0")")
app=io.github.majesgit.dualguard activity=io.github.majesgit.dualguard.MainActivity
tmp=$(mktemp -d)
helpers=()
cleanup() {
	status=$?
	adb logcat -d -v time >"$tmp/logcat" || true
	adb shell svc wifi enable || true
	if ((status)); then shot failed || true; fi
	if ((status)); then
		grep -aE -A 30 "FATAL EXCEPTION|WATCHDOG|F/libc|F/DEBUG" "$tmp/everything" | head -200 || true
		grep -E "$phone_log" "$tmp/logcat" | tail -150 || true
		echo "--- the end of the log, at $(timeout 10 adb shell 'date; pidof logd' </dev/null | tr '\r\n' '  ')"
		tail -n 10 "$tmp/logcat" || true
		adb shell "ip addr; ip rule; ip route show table all" | tail -100 || true
		for s in a b; do echo "--- server $s"; sudo cat "$tmp/$s/log" "$tmp/$s/dns" || true; done
	fi
	adb uninstall $app >/dev/null || true
	for s in a b; do
		sudo ip netns pids an-$s 2>/dev/null | xargs -r sudo kill || true
		sudo ip netns del an-$s || true
	done
	[[ ${helpers[*]} ]] && kill "${helpers[@]}" || true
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
phone_log='DualGuard|Fingerprint|Biometric|GoLog|AndroidRuntime|Vpn|Destroyed .* sockets on'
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
logged() { # TEXT [TIMES [SECONDS]]
	for ((i = 0; i < ${3:-30}; i++)); do
		adb logcat -d -s DualGuard >"$tmp/app.log"
		(($(grep -cF "$1" "$tmp/app.log") >= ${2:-1})) && return
		sleep 1
	done
	fail "the app does not report: $1"
}

shot() { if [[ $shots ]]; then mkdir -p "$shots" && adb exec-out screencap -p >"$shots/$1.png"; fi; }
# at TEXT: the middle of the element with this text or description
at() {
	phone "uiautomator dump /sdcard/ui.xml >/dev/null; cat /sdcard/ui.xml" >"$tmp/ui.xml" || true
	python3 -I - "$1" "$tmp/ui.xml" <<-'PY_'
	import re, sys, xml.etree.ElementTree as tree
	for n in tree.parse(sys.argv[2]).iter("node"):
	    # Android 10 adds the state to the text of a switch.
	    text = re.sub(" (ON|OFF)$", "", n.get("text"))
	    if sys.argv[1] in (text, n.get("content-desc")) and n.get("enabled") == "true":
	        if n.get("class") != "android.widget.TextView" or len(sys.argv[1]) > 7:
	            a, b, c, d = map(int, re.findall(r"\d+", n.get("bounds")))
	            print((a + c) // 2, (b + d) // 2)
	            break
	PY_
}
tap() { # TEXT
	local where
	for _ in {1..15}; do
		where=$(at "$1" 2>/dev/null || true)
		if [[ $where ]]; then phone input tap $where; return; fi
		sleep 1
	done
	cat "$tmp/ui.xml"
	fail "there is no '$1' on the screen"
}
list() { # back to the list of profiles. Android can handle a key after the next start of the app.
	for _ in {1..5}; do
		start
		sleep 1
		[[ $(at phone-a 2>/dev/null) ]] && return
		phone input keyevent BACK
		sleep 1
	done
	cat "$tmp/ui.xml"
	fail "the app does not show its list"
}
open() { # PROFILE: its page, as soon as the list is there
	local where
	for _ in {1..15}; do
		where=$(at "$1" 2>/dev/null || true)
		if [[ $where ]]; then phone input tap 200 ${where#* }; return; fi
		sleep 1
	done
	cat "$tmp/ui.xml"
	fail "there is no $1 in the list"
}
notified() { # whether the app shows a notification for phone-s
	phone dumpsys notification >"$tmp/notifications"
	grep -q "NotificationRecord.*pkg=$app.*tag=phone-s" "$tmp/notifications"
}
code() { # TOTP_URL STEPS
	python3 -I - "$@" <<-'PY_'
	import base64, hashlib, hmac, struct, sys, time, urllib.parse
	secret = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)["secret"][0]
	mac = hmac.new(base64.b32decode(secret + "=" * (-len(secret) % 8)), struct.pack(">Q", int(time.time()) // 30 + int(sys.argv[2])), hashlib.sha1).digest()
	pos = mac[-1] & 15
	print("%06d" % ((struct.unpack(">I", mac[pos:pos + 4])[0] & 0x7fffffff) % 10**6))
	PY_
}

last=0
# new_code TOTP_URL: sets code to one that the server has not seen, which can take a minute
new_code() {
	while (($(date +%s) / 30 < last)); do sleep 1; done
	code=$(code "$1" 1)
	last=$(($(date +%s) / 30 + 1))
}
finger() { adb emu finger touch "${1:-1}" >/dev/null; sleep 0.3; adb emu finger remove >/dev/null; }
# enroll: a fingerprint in the settings of Android, whose pages differ between the versions
# A page with "Skip" wants the finger.
enroll() {
	local where
	phone locksettings set-pin 1234 >/dev/null
	phone am start -a android.settings.FINGERPRINT_ENROLL >/dev/null
	for _ in {1..60}; do
		phone dumpsys fingerprint >"$tmp/fingerprint"
		phone "uiautomator dump /sdcard/ui.xml >/dev/null; cat /sdcard/ui.xml" >"$tmp/ui.xml" || true
		where=$(python3 -I - "$tmp/ui.xml" <<-'PY_' || true
			import re, sys, xml.etree.ElementTree as tree
			for n in tree.parse(sys.argv[1]).iter("node"):
			    if n.get("text").lower() in ("i agree", "agree", "next", "more", "start", "continue", "done"):
			        if n.get("enabled") == n.get("clickable") == "true":
			            a, b, c, d = map(int, re.findall(r"\d+", n.get("bounds")))
			            print((a + c) // 2, (b + d) // 2, n.get("text").lower())
			            break
			PY_
		)
		echo "   ${where:-no button}: $(grep -o ' text="[^"]\+' "$tmp/ui.xml" | head -1 | cut -c8-60)"
		if grep -q '"count":[1-9]' "$tmp/fingerprint" && [[ ! $where || $where == *"done" ]]; then
			phone input keyevent HOME
			return
		elif grep -q 'password="true"' "$tmp/ui.xml"; then
			phone input text 1234
			phone input keyevent ENTER
			sleep 2
		elif [[ $where ]]; then
			phone input tap ${where%% [a-z]*}
			sleep 1
		else
			finger
		fi
	done
	cat "$tmp/ui.xml" "$tmp/fingerprint"
	fail "Android has no fingerprint"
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
	# A browser accepts passkeys without TLS only on localhost.
	[[ $s == b ]] && sudo sed -i "s|^\[Server\]$|&\nWebURL = http://localhost:18080\nWebListen = 203.0.113.18:18080\nWebTLS = off|" "$tmp/b/conf"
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
start
sleep 3
shot empty
for p in CAMERA POST_NOTIFICATIONS; do phone pm grant $app android.permission.$p >/dev/null 2>&1 || true; done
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

step "another network below the VPN"
adb logcat -d -s DualGuard >"$tmp/app.log"
changes=$(grep -cF "the network has changed" "$tmp/app.log" || true)
phone svc wifi disable
logged "the network has changed" $((changes + 1))
expect "a sees 10.99.0.2" web 10.1.0.53
phone svc wifi enable

step "a device connects without the login port, and gets new settings as soon as it is back"
sudo ip netns exec an-b iptables -A INPUT -p udp --dport 51821 -j DROP
start --es connect phone-b
logged ": connected phone-b" 2
expect "b sees 10.99.0.2" web 10.2.0.53
start --es disconnect phone-b
logged "disconnected phone-b" 2
sudo ip netns exec an-b iptables -F INPUT
server b user address phone-b 10.99.0.9 >/dev/null
start --es connect phone-b
logged "new settings for phone-b"
expect "b sees 10.99.0.9" web 10.2.0.53
expect "a sees 10.99.0.2" web 10.1.0.53
start --es disconnect phone-b
logged "disconnected phone-b" 3
server b user address phone-b 10.99.0.2 >/dev/null

step "mode Strong: login with a code in the user interface, beside the other tunnel"
url=$(server b user add phone-s --address auto --out "$tmp/b/strong" | grep -o "otpauth://[^ ]*" | head -1)
start --es import "$(sudo base64 -w0 "$tmp/b/strong")"
logged "imported phone-s"
tap phone-s
tap "Code from the authenticator app" # waits for the page
phone input text 000000
tap "Log in"
logged "connecting phone-s"
shot wrong-code
tap "Code from the authenticator app" # waits for the page
phone input text "$(code "$url" 0)"
tap "Log in"
logged "connected phone-s"
expect "b sees 10.99.0.3" web 10.2.0.53
expect "a sees 10.99.0.2" web 10.1.0.53
sleep 2
shot connected

step "the end of the session: a notification, and the network stays closed"
server b kick phone-s >/dev/null
logged "login required phone-s: the administrator has ended the session"
for _ in {1..10}; do notified && break; sleep 1; done # the line in the log comes first
notified || fail "no notification"
[[ $(web 10.2.0.53) != "b sees"* ]] || fail "the network is open without a session"
expect "a sees 10.99.0.2" web 10.1.0.53
shot ended
tap "Log in" # the one in the list
tap "Code from the authenticator app" # waits for the page
phone input text "$(code "$url" 1)"
tap "Log in"
expect "b sees 10.99.0.3" web 10.2.0.53
for _ in {1..10}; do notified || break; sleep 1; done # Android takes its time
notified && fail "the notification is still there"
start --es disconnect phone-s
logged "disconnected phone-s"

step "a fingerprint instead of the code"
last=$(($(date +%s) / 30 + 1))
phone svc power stayon true
enroll
start
start --es connect phone-s
tap "Code from the authenticator app"
new_code "$url"
phone input text "$code"
tap "Log in"
logged "connected phone-s" 2
open phone-s
tap "Fingerprint or face"
tap "Confirm with a new code from the authenticator app. The one from the login does not work again."
new_code "$url"
phone input text "$code"
tap "Set up"
logged "added a fingerprint for phone-s"
sleep 1
shot fingerprint-on
server b user biometrics phone-s | tee "$tmp/keys"
grep -q android_biometrics "$tmp/keys" || fail "the server has no key"
tap "Disconnect"
logged ": disconnected phone-s" 2
tap "Connect"
sleep 3
shot fingerprint
finger 2 # a wrong one
sleep 1
finger
logged ": connected phone-s" 3
expect "b sees 10.99.0.3" web 10.2.0.53
tap "Disconnect"
logged ": disconnected phone-s" 3

step "without the fingerprints of the phone, the code is back"
phone locksettings clear --old 1234 >/dev/null
tap "Connect"
tap "Code from the authenticator app"
shot fingerprint-gone
new_code "$url"
phone input text "$code"
tap "Log in"
logged ": connected phone-s" 4
tap "Disconnect"
logged ": disconnected phone-s" 4
list

step "a passkey in the browser instead of the code"
python3 -I "$here/forward.py" 18080 203.0.113.18 & helpers+=($!)
adb reverse tcp:18080 tcp:18080 >/dev/null
# Chrome shows its welcome page otherwise.
phone "echo 'chrome --disable-fre --no-first-run --no-default-browser-check' >/data/local/tmp/chrome-command-line; am set-debug-app --persistent com.android.chrome" || true
mkfifo "$tmp/pages"
node "$here/android-passkey.js" <"$tmp/pages" >"$tmp/browser" 2>&1 & helpers+=($!)
exec 8>"$tmp/pages"
confirm() { # PAGE NUMBER: with the passkey in a browser on this computer
	echo "$1" >&8
	for _ in {1..30}; do (($(grep -c "^done" "$tmp/browser") >= $2)) && return; sleep 1; done
	cat "$tmp/browser"
	fail "the page does not accept the passkey"
}
page() { grep -o "opening http[^ ]*/$1/[^ ]*" "$tmp/app.log" | tail -1 | cut -d" " -f2; }
start --es connect phone-s
tap "Use a passkey"
tap "Use a passkey" # again, because the server has none yet
sleep 2
shot no-passkey
tap "Cancel"
confirm "$(server b user passkey phone-s | grep -o 'http[^ ]*')" 1
start --es connect phone-s
tap "Use a passkey"
logged "opening http://localhost:18080/login/"
sleep 8
shot browser
confirm "$(page login)" 2
logged ": connected phone-s" 5
expect "b sees 10.99.0.3" web 10.2.0.53
shot after-browser
phone dumpsys activity activities >"$tmp/activities"
grep -qi "ResumedActivity.*$app" "$tmp/activities" || fail "the browser is still in front"
open phone-s
tap "Add a passkey"
tap "Confirm with a new code from the authenticator app. The one from the login does not work again."
new_code "$url"
phone input text "$code"
tap "Continue"
logged "opening http://localhost:18080/register/"
for _ in {1..20}; do # the app would not get the next order while the browser starts over it
	phone dumpsys activity activities >"$tmp/activities"
	grep -qi "ResumedActivity.*$app" "$tmp/activities" || break
	sleep 1
done
sleep 2
start --es disconnect phone-s
logged ": disconnected phone-s" 5
exec 8>&-
list

step "a security key instead of the code"
"$bin/androidkey" 127.0.0.1:18090 & helpers+=($!)
adb reverse tcp:18090 tcp:18090 >/dev/null
# hold PIN TIMES: the key in software to the phone, which is the waiting number TIMES
hold() {
	tap "PIN of the security key"
	phone input text "$1"
	tap "Continue"
	logged "waiting for a security key" "$2"
	shot "key-$2"
	phone am broadcast -n $app/.TestKey --es port 18090 >/dev/null
}
start --es connect phone-s
tap "Use a security key"
sleep 3
shot no-key # the server has none yet, so the question for the code is back
tap "Code from the authenticator app"
new_code "$url"
phone input text "$code"
tap "Log in"
logged ": connected phone-s" 6
open phone-s
tap "Add a security key"
hold 654321 1
sleep 2
shot key-wrong-pin
hold 123456 2
tap "Confirm with a new code from the authenticator app. The one from the login does not work again."
new_code "$url"
phone input text "$code"
tap "Set up"
logged "added a security key for phone-s"
shot key-added
tap "OK"
server b user biometrics phone-s >"$tmp/keys"
grep -q security_key "$tmp/keys" || fail "the server has no security key"
tap "Disconnect"
logged ": disconnected phone-s" 6
tap "Connect"
tap "Use a security key"
hold 123456 3
logged ": connected phone-s" 7
expect "b sees 10.99.0.3" web 10.2.0.53
start --es disconnect phone-s
logged ": disconnected phone-s" 7
start
for _ in 1 2; do [[ $(at phone-a 2>/dev/null) ]] || phone input keyevent BACK; done

step "details and camera"
open phone-a
sleep 2
shot details
phone input keyevent BACK
tap "Add VPN"
sleep 1
shot add
tap "Scan a QR code"
logged "the camera works"
shot scan
phone input keyevent BACK

step "on demand: with mobile data, but not in the trusted WLAN"
for p in ACCESS_COARSE_LOCATION ACCESS_FINE_LOCATION ACCESS_BACKGROUND_LOCATION; do phone pm grant $app android.permission.$p; done
phone settings put secure location_mode 3
phone cmd location set-location-enabled true >/dev/null 2>&1 || true
phone svc wifi enable
for _ in {1..30}; do
	phone dumpsys wifi >"$tmp/wifi"
	grep -q 'SSID: "AndroidWifi"\|SSID: AndroidWifi' "$tmp/wifi" && break
	sleep 1
done
adb logcat -c || true
open phone-b
tap "On demand"
logged ": connected phone-b"
logged "on demand: connecting phone-b"
expect "b sees 10.99.0.2" web 10.2.0.53
tap "In WLANs"
tap "In all except these"
tap "Add a WLAN"
sleep 2
shot add-wlan
tap "Add" # the dialog already has the name of the current one
logged "on demand: disconnecting phone-b"
logged "disconnected phone-b"
[[ $(at AndroidWifi) ]] || fail "the WLAN is not in the list"
shot on-demand
phone input keyevent BACK
phone svc wifi disable
logged ": connected phone-b" 2
expect "b sees 10.99.0.2" web 10.2.0.53
phone svc wifi enable
logged "disconnected phone-b" 2
expect "a sees 10.99.0.2" web 10.1.0.53

step "on demand: the user has the last word"
phone svc wifi disable
logged ": connected phone-b" 3
start --es disconnect phone-b
logged "disconnected phone-b" 3
sleep 20
logged ": connected phone-b" 3
(($(grep -cF ": connected phone-b" "$tmp/app.log") == 3)) || fail "phone-b is connected again"

restart() {
	phone cmd appops write-settings
	sleep 2
	adb reboot
	sleep 5
	timeout 240 adb wait-for-device shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 1; done' </dev/null
}

step "on demand after a restart of the phone, without opening the app"
restart
logged "on demand: starting after android.intent.action.BOOT_COMPLETED" 1 90
logged ": connected phone-b" 1 60
expect "b sees 10.99.0.2" web 10.2.0.53
[[ $(web 10.1.0.53) != "a sees"* ]] || fail "phone-a is connected, too"
phone dumpsys activity services $app >"$tmp/services"
grep -q "isForeground=true" "$tmp/services" || fail "the service does not run in the foreground"

step "always-on VPN restores the other tunnel after a restart"
phone settings put secure always_on_vpn_app $app
restart
# Only the start by the system brings phone-a back, see the step before. This does not look into
# the log: Android 10 once had no line of anyone in it from this moment on.
for _ in {1..40}; do [[ $(web 10.1.0.53) == "a sees"* ]] && break; sleep 2; done
expect "a sees 10.99.0.2" web 10.1.0.53
expect "b sees 10.99.0.2" web 10.2.0.53
phone settings delete secure always_on_vpn_app
start
for _ in {1..20}; do [[ $(at phone-a 2>/dev/null) ]] && break; sleep 1; done
shot restarted
start --es disconnect phone-b
logged "disconnected phone-b"

step "without a tunnel, nothing is left"
start --es disconnect phone-a
logged "disconnected phone-a"
sleep 2
grep -q "198.18.53.1" <<<"$(phone ip addr)" && fail "the interface is still there"
grep -q "FATAL EXCEPTION" <<<"$(adb logcat -d)" && fail "the app has crashed"
step "passed"
