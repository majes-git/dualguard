#!/bin/bash
# Tests the plugin for Session Smart Routers with a simulated SSR: each of two
# containers is conductor and router at once.
# Usage: test/ssr.sh IMAGE PLUGIN_RPM, as root. BUILD_OPTIONS go to
# docker build. SSR_PACKAGES can be a directory with 128T-plugin-support-files and
# t128-kni-namespace-scripts from Juniper, which then replace the simulated ones.
set -euo pipefail
image=$1 rpm=$(realpath "$2")
[[ -z ${SSR_PACKAGES:-} ]] || SSR_PACKAGES=$(realpath "$SSR_PACKAGES")
cd "$(dirname "$0")"
tmp=$(mktemp -d) net=dualguard-ssr
one=$net-1 two=$net-2
cleanup() { docker rm -f $one $two >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; }
trap 'cleanup; rm -rf "$tmp"' EXIT
fail() { echo "FAILED: $*"; docker exec $one journalctl --no-pager -n 40 -u dualguard-server || true; exit 1; }
in_one() { docker exec -i $one "$@"; }
in_two() { docker exec -i $two "$@"; }
wait_for() { for _ in {1..40}; do "$@" >/dev/null 2>&1 && return; sleep 0.5; done; fail "timeout: $*"; }

# commit BOX CONFIG_JSON: what the conductor and the router do on a commit
commit() {
	local box=$1
	python3 ssr/toxml.py <<<"$2" >"$tmp/config.xml"
	docker cp -q "$tmp/config.xml" $box:/tmp/config.xml
	docker exec -i $box sh -c 'cat >/tmp/config.json' <<<"$2"
	docker exec $box sh -c 'cd /usr/libexec/128T-dualguard/scripts && ./validator -p /tmp/config.json >/tmp/problems.json && ./generate_config -p /tmp/config.json -m json >/tmp/generated.json && ./generate_pillar -p /tmp/config.xml'
	docker exec $box python3 -c 'import json; e = json.load(open("/tmp/problems.json"))["errors"]; assert not e, e'
}
apply() { # BOX, prints only what matters
	docker exec $1 salt-call --local --retcode-passthrough --state-output=mixed --log-level=error state.apply dualguard saltenv=plugins >"$tmp/salt" 2>&1 ||
		{ [[ ${2:-} == may-fail ]] || { cat "$tmp/salt"; fail "the state failed in $1"; }; return 1; }
}
unchanged() { apply $1; grep -q 'changed=' "$tmp/salt" && { cat "$tmp/salt"; fail "a second run changes something in $1"; } || true; }

config() { # ROLE SYNC_FROM [EXTRA]
	cat <<-JSON
		{"config": {"authority": {"router": [{"name": "r1", "node": [{"name": "node1", "asset-id": "router"}],
		"dualguard": {"endpoint": "vpn.example.com", "service-address": ["203.0.113.10/32"], "address": ["10.0.0.1/24"],
		"role": "$1", "sync-from": $2, "api-port": 8444, "tls-fallback": true, "issuer": "Example",
		"management-access": [{"source": "netadmin"}], "tenant-prefixes": [{"tenant": "vpn", "source-address": ["10.0.0.0/24"]}]}}]}}}
	JSON
}

echo "== start"
cleanup
docker network create $net >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=$one -addext "subjectAltName=DNS:$one,DNS:$two" \
	-keyout "$tmp/tls.key" -out "$tmp/tls.certificate" 2>/dev/null
docker build -q ${BUILD_OPTIONS:-} -t $net --build-arg IMAGE="$image" ssr >/dev/null
for box in $one $two; do
	docker run -d --name $box --hostname $box --network $net --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup $net >/dev/null
	docker cp -q "$rpm" $box:/tmp/plugin.rpm
	docker cp -q "$tmp/tls.certificate" $box:/etc/pki/ca-trust/source/anchors/test.pem
	docker exec $box update-ca-trust
	wait_for docker exec $box systemctl is-active 128T
	docker exec $box rpm -i /tmp/plugin.rpm
	if [[ -n ${SSR_PACKAGES:-} ]]; then
		docker cp -q "$SSR_PACKAGES" $box:/tmp/packages
		docker exec $box sh -c 'rpm -i --nodeps --force --noscripts /tmp/packages/*.rpm'
	fi
	docker exec $box salt-call --local --log-level=error saltutil.sync_all saltenv=plugins >/dev/null
done

echo "== a router without DualGuard"
commit $one '{"config": {"authority": {"router": [{"name": "r1", "node": [{"name": "node1", "asset-id": "router"}]}]}}}' | grep -qx router || fail "no data for the router"
unchanged $one

echo "== a missing certificate is reported"
commit $one "$(config active null)" | grep -qx router || fail "the change was not reported"
apply $one may-fail && fail "the state passed without a certificate"
grep -q "need a certificate" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }

echo "== first setup, the interface comes last"
for f in tls.certificate tls.key; do docker cp -q "$tmp/$f" $one:/etc/128technology/dualguard/$f; done
[[ -z $(commit $one "$(config active null)") ]] || fail "an unchanged configuration was reported"
apply $one
in_one ssr-interface /tmp/generated.json
wait_for in_one ip netns exec dualguard ip link show dualguard0
wait_for in_one dualguard-server status
in_one cat /etc/ssr-upgrade/data-transfer.d/90-dualguard.yml | grep -q /etc/128technology/dualguard/ || fail "an upgrade would lose the certificate"
[[ $(in_one /etc/128technology/plugins/network-scripts/host/dualguard/monitoring) == up ]] || fail "monitoring does not say up"
unchanged $one

echo "== users and state"
in_one sh -c 'cd /tmp && dualguard-server user add alice' >/dev/null
in_one /etc/128technology/plugins/network-scripts/host/dualguard/state --kni-interface=dualguard --kni-ip=169.254.141.6 |
	python3 -c 'import json, sys; d = json.load(sys.stdin)["dualguard"]; assert d == {"status": "running", "users": 1, "connected users": {}}, d'
[[ $(in_one /usr/local/libexec/dualguard-state --summary) == $'Status,Users,Connected\nrunning,1,0' ]] || fail "summary"
in_one /usr/local/libexec/dualguard-state --detail | grep -qx 'alice,10.0.0.2,disconnected,-,-,-,-' || fail "detail"

echo "== a change restarts the server"
pid() { in_one systemctl show -p MainPID --value dualguard-server; }
before=$(pid)
commit $one "$(config active null | sed 's/Example/Other/')" >/dev/null
apply $one
wait_for in_one dualguard-server status
[[ $(pid) != "$before" ]] || fail "no restart"
in_one dualguard-server user list | grep -q alice || fail "the user is gone"

echo "== the namespace is replaced"
in_one ssr-interface /tmp/generated.json
in_one /etc/128technology/plugins/network-scripts/host/dualguard/reinit --kni-interface=dualguard --kni-ip=169.254.141.6 --kni-prefix-length=30 --kni-gateway=169.254.141.5 --namespace=dualguard:7
wait_for in_one ip netns exec dualguard ip link show dualguard0

echo "== standby router"
in_two mkdir -p -m 700 /etc/128technology/dualguard
for f in tls.certificate tls.key; do docker cp -q "$tmp/$f" $two:/etc/128technology/dualguard/$f; done
token=$(in_one dualguard-server token add standby --sync | grep -oE '[A-Za-z0-9_-]{30,}' | head -1)
# The API is in the namespace of the SSR, so forward it here.
in_one sh -c 'cat >/tmp/forward.py && (python3 /tmp/forward.py >/tmp/forward.log 2>&1 &)' <ssr/forward.py
commit $two "$(config standby "\"https://$one:8444\"")" >/dev/null
apply $two may-fail && fail "the state passed without a token"
grep -q "token for the other router is missing" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }
in_two sh -c 'umask 077; cat >/etc/128technology/dualguard/sync.token' <<<"$token"
apply $two
wait_for in_two grep -q alice /etc/dualguard/server.conf
in_two systemctl is-active dualguard-server && fail "the standby server runs"
[[ $(in_two /etc/128technology/plugins/network-scripts/host/dualguard/monitoring) == down ]] || fail "the standby does not say down"
[[ $(in_two /usr/local/libexec/dualguard-state --summary | tail -1) == standby,* ]] || fail "standby state"
unchanged $two

echo "== switch to the other router"
commit $two "$(config active "\"https://$one:8444\"")" >/dev/null
apply $two
in_two ssr-interface /tmp/generated.json
wait_for in_two dualguard-server status
in_two dualguard-server status | grep -q alice || fail "the user is missing after the switch"

echo "== remove"
commit $one '{"config": {"authority": {"router": [{"name": "r1", "node": [{"name": "node1", "asset-id": "router"}]}]}}}' >/dev/null
apply $one
in_one systemctl is-active dualguard-server && fail "the server still runs"
in_one test ! -e /usr/local/sbin/dualguard-server -a -e /etc/128technology/dualguard/server.conf || fail "leftovers, or the keys are gone"
unchanged $one
in_one rpm -e 128T-dualguard
echo "== passed"
