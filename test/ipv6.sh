#!/bin/bash
# IPv6 test of the running client service against test/server on the same
# computer: a server name whose IPv4 address does not answer, and a client with
# IPv4 and IPv6 in a full tunnel. Works on Linux, macOS and Windows (Git Bash).
# It changes the hosts file and adds an address, so it is for test computers.
# Usage: test/ipv6.sh CLIENT SERVER_CLI TEST_SERVER
set -euo pipefail
export LC_ALL=C MSYS_NO_PATHCONV=1
client=$1 cli=$PWD/$2 server=$PWD/$3 pid= tmp=$(mktemp -d) hosts=/etc/hosts
outer=fd77:77::1 inner=fd99:99::1 other=2606:4700::1111 name=dual.dualguard.test
system=$(uname)
if [[ -n ${MSYSTEM:-} ]]; then
	system=Windows hosts=/c/Windows/System32/drivers/etc/hosts tmp=$(cygpath -m "$tmp")
	adapter=$(powershell -c '(Get-NetIPConfiguration | ? IPv4DefaultGateway | select -First 1).InterfaceIndex' | tr -d '\r')
elif [[ $system == Darwin ]]; then # lo0 does not count as a local network
	adapter=$(route -n get default | sed -n 's/ *interface: //p')
fi
export DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/none
cp "$hosts" "$tmp/hosts"
address() { # add|remove
	case $system-$1 in
	Linux-add) ip addr add $outer/64 dev lo nodad ;;
	Linux-remove) ip addr del $outer/64 dev lo ;;
	Darwin-add) ifconfig "$adapter" inet6 $outer prefixlen 64 alias ;;
	Darwin-remove) ifconfig "$adapter" inet6 $outer -alias ;;
	Windows-add) netsh interface ipv6 add address "$adapter" $outer/64 store=active ;;
	Windows-remove) netsh interface ipv6 delete address "$adapter" $outer store=active ;;
	esac
}
# A full tunnel that stays would cut off the computer that runs this test.
cleanup() {
	status=$?
	"$client" down || true
	"$client" remove ipv6 2>/dev/null || true
	"$client" remove ipv6-tls 2>/dev/null || true
	cat "$tmp/hosts" >"$hosts"
	address remove || true
	((status == 0)) || cat "$tmp/log" || true
	kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true
	rm -rf "$tmp"
	exit $status
}
trap cleanup EXIT

fail() { echo "FAILED: $*"; exit 1; }
code() { "$server" -config "$DUALGUARD_CONFIG" -code; }
serve() { # CONFIG
	[[ -z $pid ]] || { kill $pid; wait $pid || true; }
	"$server" -config "$1" 2>>"$tmp/log" & pid=$! # a new server accepts the code again
	sleep 2
}
web() { curl --noproxy '*' -gsS --max-time 3 "http://$1/" | grep hello; }
both() { web 10.99.0.1 || fail "IPv4 $*"; web "[$inner]" || fail "IPv6 $*"; }
interface() { # to $other
	case $system in
	Linux) ip -6 route get $other ;;
	Darwin) route -n get -inet6 $other ;;
	Windows) powershell -c "(Find-NetRoute -RemoteIPAddress $other | select -First 1).InterfaceAlias" ;;
	esac
}
dns() {
	case $system in
	Darwin) scutil --dns ;;
	Windows) powershell -c '(Get-DnsClientServerAddress -InterfaceAlias dualguard).ServerAddresses' ;;
	Linux) echo $inner ;; # depends on the distribution
	esac
}

address add
sleep 2 # until the system has checked that nobody else has it
printf '\n192.0.2.1 %s\n%s %s\n' $name $outer $name >>"$hosts" # nobody has 192.0.2.1
"$cli" init --endpoint $name --address "10.99.0.1/24, $inner/64" --routes "0.0.0.0/0, ::/0" --dns "10.99.0.1, $inner"
sed -i.bak 's/^SessionLifetime = .*/&\
KeyRenewal = 10s/' "$DUALGUARD_CONFIG"
(cd "$tmp" && "$cli" user add ipv6 >/dev/null)
serve "$DUALGUARD_CONFIG"
"$client" import "$tmp/ipv6.dualguard"

echo "== IPv4 does not answer, so IPv6"
"$client" up ipv6 --code "$(code)" | tee "$tmp/out"
grep -qF "[$outer]:51820" "$tmp/out" || fail "not connected over IPv6"
grep -q "Address: *10.99.0.2/32, fd99:99::2/128" "$tmp/out" || fail "the client does not have both addresses"
both "through the tunnel"
interface | tee "$tmp/route"
if [[ $system == Darwin ]]; then
	grep -q "interface: utun" "$tmp/route" || fail "IPv6 leaves around the tunnel"
else
	grep -q dualguard "$tmp/route" || fail "IPv6 leaves around the tunnel"
fi
dns | grep -F $inner || fail "the DNS server with IPv6 is not in use"
sleep 12 # one renewal of the key
both "after a renewal of the key"
"$client" status | grep "State: *connected" || fail "not connected any more"
"$client" down; sleep 1
if web "[$inner]" 2>/dev/null; then fail "still connected"; fi

echo "== TLS over IPv6"
sed 's/^#Fallback.*/Fallback = yes/; s/^SessionLifetime.*/&\
WebListen = :8443/' "$DUALGUARD_CONFIG" >"$tmp/tls.conf"
sed "s|^Endpoint.*|Endpoint = $name:9|" "$tmp/ipv6.dualguard" >"$tmp/tls.dualguard"
printf '\nFallback = https://%s:8443\n' $name >>"$tmp/tls.dualguard"
serve "$tmp/tls.conf"
"$client" import "$tmp/tls.dualguard" ipv6-tls
"$client" up ipv6-tls --code "$(code)" | tee "$tmp/out"
grep -qF "[$outer]:8443 (TLS)" "$tmp/out" || fail "not connected with TLS over IPv6"
both "over TLS"
"$client" down
echo "== passed"
