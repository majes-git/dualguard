#!/bin/bash
# Test of DNSDomains with the running client service against test/server on the same
# computer: only names in these domains may go to the DNS server of the VPN. Works on
# Linux with systemd-resolved, macOS and Windows (Git Bash).
# Usage: test/dns.sh CLIENT SERVER_CLI TEST_SERVER [ADDRESS_OF_THIS_COMPUTER]
set -euo pipefail
export LC_ALL=C MSYS_NO_PATHCONV=1
client=$1 cli=$PWD/$2 server=$PWD/$3 address=${4:-127.0.0.1} pid= tmp=$(mktemp -d)
answer=10.99.0.77 # of test/server for every name
rules='HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
policy='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig'
system=$(uname)
[[ -z ${MSYSTEM:-} ]] || system=Windows tmp=$(cygpath -m "$tmp")
export DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/none
cleanup() {
	status=$?
	if ((status)); then
		cat "$tmp/log" || true
		case $system in
		Linux) resolvectl status ;;
		Darwin) scutil --dns ;;
		Windows) powershell -c 'Get-DnsClientNrptRule; Get-DnsClientNrptPolicy; Get-DnsClientServerAddress' ;;
		esac
	fi
	"$client" down || true
	"$client" remove dns 2>/dev/null || true
	[[ $system != Windows ]] || powershell -c "Remove-Item -Recurse -ErrorAction Ignore '$policy\\{dualguard-test}'" || true
	kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

fail() { echo "FAILED: $*"; exit 1; }
lookup() {
	case $system in
	Linux) resolvectl query -4 --cache=no "$1" ;;
	Darwin) dscacheutil -q host -a name "$1" ;;
	Windows) powershell -c "Resolve-DnsName -Type A -DnsOnly $1 | % IPAddress" ;;
	esac 2>&1 || true
}
inside() {
	local out
	out=$(lookup "$1")
	[[ $out == *$answer* ]] || fail "$1 does not come from the VPN: $out"
	echo "   $1: from the VPN"
}
outside() {
	local out
	out=$(lookup "$1")
	[[ $out != *$answer* ]] || fail "$1 comes from the VPN"
	if grep -F "dns: $1 " "$tmp/log"; then fail "the VPN got a query for $1"; fi
	echo "   $1: not from the VPN"
}
connect() {
	[[ -z $pid ]] || { kill $pid; wait $pid || true; }
	"$server" -config "$DUALGUARD_CONFIG" 2>>"$tmp/log" & pid=$! # a new server accepts the code again
	sleep 2
	"$client" up dns --code "$("$server" -config "$DUALGUARD_CONFIG" -code)" | tee "$tmp/status"
	sleep 2
}
setting() { # LINE for the profile
	cat >"$tmp/editor.sh" <<-EDIT
		file=\$1
		[[ -z \${MSYSTEM:-} ]] || file=\$(cygpath "\$1")
		sed -i.bak '/^DNSDomains/d' "\$file"
		echo "$1" >>"\$file"
	EDIT
	EDITOR="bash $tmp/editor.sh" MSYS2_ENV_CONV_EXCL=EDITOR "$client" edit dns
}
n=$RANDOM # no answers from a cache

"$cli" init --endpoint "$address" --routes 10.99.0.0/24 --dns 10.99.0.1
(cd "$tmp" && "$cli" user add dns --address auto >/dev/null)
sed -i.bak 's/^#DNSDomains.*/DNSDomains = corp.example.com, firma.local/; s/^#ClientMetric.*/ClientMetric = 1/' "$DUALGUARD_CONFIG"
"$client" import "$tmp/dns.dgconf"

echo "== only the domains of the server"
connect
grep -q "10.99.0.1, only for corp.example.com, firma.local" "$tmp/status" || fail "the status does not show the domains"
inside "a$n.corp.example.com"
inside "a$n.b.corp.example.com"
inside corp.example.com
inside "a$n.firma.local"
outside "a$n.example.com"
outside "a${n}corp.example.com"
outside one.one.one.one
[[ $(lookup one.one.one.one) == *1.1.1.1* || $(lookup one.one.one.one) == *1.0.0.1* ]] || fail "other names do not work"
if [[ $system == Windows ]]; then
	echo "== a service that was killed leaves no rules"
	count() { powershell -c "@(Get-ChildItem -ErrorAction Ignore '$rules' | ? PSChildName -like '{D6A1D6C7*').Count" | tr -d '\r'; }
	[[ $(count) == 1 ]] || fail "$(count) rules instead of one"
	powershell -c 'Stop-Process -Force (Get-CimInstance Win32_Service -Filter "Name=\"dualguard\"").ProcessId'
	for i in {1..20}; do [[ $(count) == 0 ]] && break; sleep 1; done
	[[ $(count) == 0 ]] || fail "the rule is still there"
else
	"$client" down
fi
echo "== disconnected"
sleep 2
outside "b$n.corp.example.com"

echo "== the profile replaces them"
setting "DNSDomains = other.example.com"
connect
inside "c$n.other.example.com"
outside "c$n.corp.example.com"
"$client" down
setting "DNSDomains = all"
connect
if grep "only for" "$tmp/status"; then fail "the status still shows domains"; fi
inside "d$n.corp.example.com"
inside "d$n.example.com"
"$client" down

if [[ $system == Windows ]]; then
	echo "== all names, if there are rules in a group policy"
	setting "DNSDomains = corp.example.com"
	powershell -c "New-Item -Force '$policy\\{dualguard-test}' | Out-Null"
	connect
	if grep "only for" "$tmp/status"; then fail "the status still shows domains"; fi
	[[ $(count) == 0 ]] || fail "there is a rule that Windows ignores"
	inside "e$n.corp.example.com"
	"$client" down
fi
echo "== passed"
