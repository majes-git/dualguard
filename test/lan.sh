#!/bin/bash
# Checks on Windows what a full tunnel blocks. A container is the other computer
# in the local network. Run it in Git Bash after test/smoke.sh.
# Usage: test/lan.sh CLIENT SERVER_CLI TEST_SERVER LAN_HELPER
set -euo pipefail
client=$1 cli=$PWD/$2 server=$PWD/$3 lan=$PWD/$4 pid= listener= forwarder= box=dualguard-lan
image=mcr.microsoft.com/windows/nanoserver:ltsc2025
internet=1.1.1.1
tmp=$(cygpath -m "$(mktemp -d)")
export DUALGUARD_CONFIG=$tmp/server.conf MSYS_NO_PATHCONV=1
cleanup() {
	(($?)) && [[ -f $tmp/log ]] && tail "$tmp/log"
	"$client" down || true
	"$client" remove lan || true
	kill $pid $listener $forwarder 2>/dev/null || true
	route delete $internet >/dev/null || true
	"$client" remove tls || true
	docker rm -f $box >/dev/null || true
}
trap cleanup EXIT

programs="$(cygpath -w "$(dirname "$lan")"):C:\\test"
docker run -d --name $box -v "$programs" $image 'C:\test\lan.exe' listen 7777 53 >/dev/null
address() { docker inspect -f "{{range .NetworkSettings.Networks}}{{.$1}}{{end}}" $box; }
other=$(address IPAddress) host=$(address Gateway)
"$lan" listen 7778 & listener=$!
# This route leads around the tunnel. Only the filters stop this traffic.
read -r uplink gateway < <(powershell -c '$c = Get-NetIPConfiguration | ? IPv4DefaultGateway | select -First 1; "$($c.IPv4Address.IPAddress) $($c.IPv4DefaultGateway.NextHop)"' | tr -d '\r')
route add $internet mask 255.255.255.255 "$gateway" >/dev/null

# expect NAME yes|no COMMAND...
expect() {
	local name=$1 want=$2 got=yes
	shift 2
	"$@" 2>"$tmp/error" || got=no
	echo "   $name: $got"
	[[ $got == "$want" ]] || { echo "FAILED: expected $want"; cat "$tmp/error"; exit 1; }
}
check() { # LOCAL_NETWORK DNS_SERVER_IN_IT INTERNET
	expect "to the local network" "$1" "$lan" dial "$other:7777"
	expect "from the local network" "$1" docker exec $box 'C:\test\lan.exe' dial "$host:7778"
	expect "DNS server in the local network" "$2" "$lan" dial "$other:53"
	expect "Internet around the tunnel" "$3" "$lan" dial $internet:443
}
connect() { # PROFILE
	[[ -z $pid ]] || { kill $pid; wait $pid || true; }
	"$server" -config "$DUALGUARD_CONFIG" 2>>"$tmp/log" & pid=$! # a new server accepts the code again
	sleep 2
	"$client" up $1 --code "$("$server" -config "$DUALGUARD_CONFIG" -code)" >/dev/null
	expect "through the tunnel" yes "$lan" dial 10.99.0.1:80
}

"$cli" init --endpoint "$uplink" --routes 0.0.0.0/0 --dns 10.99.0.1
(cd "$tmp" && DUALGUARD_SOCKET=$tmp/none "$cli" user add lan --address auto >/dev/null)
"$client" import "$tmp/lan.dgconf"
echo "== not connected"; check yes yes yes
echo "== full tunnel"; connect lan; check no no no
echo "== local network allowed"; "$lan" allow lan; sleep 2; check yes no no
expect "through the tunnel" yes "$lan" dial 10.99.0.1:80
echo "== and blocked again"; "$lan" block lan; sleep 2; check no no no
echo "== allowed before the login"; "$lan" allow lan; connect lan; sleep 1; check yes no no
echo "== with a metric that is worse than the one of the network"
sed -i 's/^#ClientMetric.*/ClientMetric = 5000/' "$DUALGUARD_CONFIG"
connect lan; sleep 2; check yes no no
expect "metric" yes powershell -c 'exit (Get-NetIPInterface -InterfaceAlias dg0 -AddressFamily IPv4).InterfaceMetric -ne 5000'
expect "Internet into the tunnel" yes powershell -c 'exit (Find-NetRoute -RemoteIPAddress 8.8.8.8)[0].InterfaceAlias -ne "dg0"'
expect "through the tunnel" yes "$lan" dial 10.99.0.1:80
echo "== disconnected"; "$client" down; sleep 1; check yes yes yes

# From here, "lan forward" stands between the client and the server, so that it
# can block UDP. Both are on this computer: Windows applies the filters to its
# containers as well, so a server in one could not answer.
export DUALGUARD_CONFIG=$tmp/tls.conf
"$cli" init --endpoint "$uplink" --routes 0.0.0.0/0 --dns 10.99.0.1
sed -i 's/^#Fallback.*/Fallback = yes/; s/^SessionLifetime.*/&\nWebListen = 127.0.0.1:8443\nKeyRenewal = 10s/' "$DUALGUARD_CONFIG"
(cd "$tmp" && DUALGUARD_SOCKET=$tmp/none "$cli" user add tls --address auto >/dev/null)
"$client" import "$tmp/tls.dgconf"
"$lan" forward "$uplink" 127.0.0.1 "$tmp" & forwarder=$!
uses() { grep -qF "$1" <<<"$("$client" status)"; }
wait_for() { # SECONDS COMMAND...
	local end=$((SECONDS + $1))
	shift
	until "$@"; do
		((SECONDS < end)) || { echo "FAILED: $*"; "$client" status; exit 1; }
		"$lan" dial 10.99.0.1:80 2>/dev/null || true
		sleep 1
	done
}

echo "== TLS from beside the full tunnel to the Internet"
# This web server is not a VPN server. Its refusal shows that the client gets
# through to it while the filters stop everybody else.
cp "$tmp/tls.conf" "$tmp/own.conf"
sed -i 's/^WebListen.*/&\nWebURL = https:\/\/dns.google/' "$tmp/tls.conf"
connect tls
uses "$uplink:51820"
touch "$tmp/block"
refused() { grep -aqE "8\.8\.[48]\.[48]:443 does not offer the VPN over TLS" /c/ProgramData/dualguard/log.bin; }
wait_for 60 refused
check no no no
"$client" down

echo "== login over TLS, UDP is blocked"
cp "$tmp/own.conf" "$tmp/tls.conf"
"$client" remove tls # it has learned the address of the web server
"$client" import "$tmp/tls.dgconf"
connect tls
uses "$uplink:8443 (TLS)"
check no no no
echo "== UDP works again"
mv "$tmp/block" "$tmp/unblocked"
touch "$tmp/reset"
wait_for 40 uses "$uplink:51820"
wait_for 20 "$lan" dial 10.99.0.1:80
echo "== UDP is blocked during the session"
touch "$tmp/block"
SECONDS=0
wait_for 60 uses "(TLS)"
echo "   changed after $SECONDS s"
wait_for 20 "$lan" dial 10.99.0.1:80
check no no no
echo "== passed"
