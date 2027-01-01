#!/bin/bash
# Tests the plugin for Session Smart Routers with a simulated SSR: two containers
# are the nodes of a router, and each is its own conductor.
# Usage: test/ssr.sh IMAGE PLUGIN_RPM, as root. BUILD_OPTIONS go to
# docker build. SSR_PACKAGES can be a directory with 128T-plugin-support-files and
# t128-kni-namespace-scripts from Juniper, which then replace the simulated ones.
set -euo pipefail
image=$1 rpm=$(realpath "$2")
[[ -z ${SSR_PACKAGES:-} ]] || SSR_PACKAGES=$(realpath "$SSR_PACKAGES")
cd "$(dirname "$0")"
tmp=$(mktemp -d) net=dualguard-ssr${SSR_PACKAGES:+-packages}
one=$net-1 two=$net-2
cleanup() { docker rm -f $one $two >/dev/null 2>&1 || true; docker network rm $net >/dev/null 2>&1 || true; }
trap 'cleanup; rm -rf "$tmp"' EXIT
fail() {
	echo "FAILED: $*"
	for box in $one $two; do docker exec $box journalctl --no-pager -n 30 -u dualguard-server || true; done
	exit 1
}
in_one() { docker exec -i $one "$@"; }
in_two() { docker exec -i $two "$@"; }
wait_for() { for _ in {1..40}; do "$@" >/dev/null 2>&1 && return; sleep 0.5; done; fail "timeout: $*"; }

# commit BOX CONFIG_JSON: what the conductor and the router do on a commit
has() { grep "$@" >/dev/null; } # unlike grep -q, it reads everything, so that the program before it can finish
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

node='{"name": "node0", "asset-id": "router"}'
none='{"config": {"authority": {"router": [{"name": "r1", "node": ['$node']}]}}}'
tls=', "tls-cert": "/etc/tls/cert.pem", "tls-key": "/etc/tls/key.pem"'
config() { # SETTINGS [NODES]
	cat <<-JSON
		{"config": {"authority": {"router": [{"name": "r1", "node": [${2:-$node}],
		"dualguard": {"endpoint": "vpn.example.com", "tunnel-subnet": "10.0.0.0/24",
		"tunnel-tenant": "vpn"$tls$1}}]}}}
	JSON
}
advanced() { echo ", \"advanced\": {\"issuer\": \"$1\", \"api-access\": [\"admin\"]}"; }

echo "== start"
cleanup
docker network create $net >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 60 -subj /CN=$one -addext "subjectAltName=DNS:$one,DNS:$two" \
	-keyout "$tmp/key.pem" -out "$tmp/cert.pem" 2>/dev/null
docker build -q ${BUILD_OPTIONS:-} -t $net --build-arg IMAGE="$image" ssr >/dev/null
for box in $one $two; do
	docker run -d --name $box --hostname $box --add-host vpn.example.com:203.0.113.10 --network $net --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup $net >/dev/null
	docker cp -q "$rpm" $box:/tmp/plugin.rpm
	wait_for docker exec $box systemctl is-active 128T
	docker exec $box rpm -i /tmp/plugin.rpm
	if [[ -n ${SSR_PACKAGES:-} ]]; then
		docker cp -q "$SSR_PACKAGES" $box:/tmp/packages
		docker exec $box sh -c 'rpm -i --nodeps --force --noscripts /tmp/packages/*.rpm'
	fi
	docker exec $box salt-call --local --log-level=error saltutil.sync_all saltenv=plugins >/dev/null
done

echo "== before the first commit"
unchanged $one
grep -q "Unable to cache\|ERROR" "$tmp/salt" && { cat "$tmp/salt"; fail "errors without data"; }

echo "== a router without DualGuard"
commit $one "$none" | has -x router || fail "no data for the router"
unchanged $one

echo "== a missing certificate is reported"
commit $one "$(config "")" | has -x router || fail "the change was not reported"
apply $one may-fail && fail "the state passed without a certificate"
grep -q "/etc/tls/key.pem is missing" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }

echo "== first setup, the interface comes last"
for box in $one $two; do
	docker exec $box mkdir -p /etc/tls
	for f in cert.pem key.pem; do docker cp -q "$tmp/$f" $box:/etc/tls/$f; done
done
[[ -z $(commit $one "$(config "")") ]] || fail "an unchanged configuration was reported"
apply $one
in_one ssr-interface /tmp/generated.json node0
wait_for in_one ip netns exec dualguard ip link show dg0
wait_for in_one dualguard-server status
in_one cat /etc/ssr-upgrade/data-transfer.d/90-dualguard.yml | has /etc/tls/key.pem || fail "an upgrade would lose the certificate"
[[ $(in_one /etc/128technology/plugins/network-scripts/host/dualguard/monitoring) == up ]] || fail "monitoring does not say up"
unchanged $one

echo "== users and state"
in_one sh -c 'cd /tmp && dualguard-server user add alice --address auto' >/dev/null
in_one /etc/128technology/plugins/network-scripts/host/dualguard/state --kni-interface=dualguard --kni-ip=169.254.141.6 |
	python3 -c 'import json, sys; d = json.load(sys.stdin)["dualguard"]; assert d == {"status": "running", "users": 1, "connected users": {}}, d'
[[ $(in_one /usr/local/libexec/dualguard-state --summary) == $'Status,Users,Connected\nrunning,1,0' ]] || fail "summary"
in_one /usr/local/libexec/dualguard-state --detail | has -x 'alice,10.0.0.2,disconnected,-,-,-,-' || fail "detail"
token=$(in_one dualguard-server token add tool 2>/dev/null)
in_one curl -sk -m 5 -H "Authorization: Bearer $token" https://169.254.141.6:8444/v1/users | has '"name":"alice"' || fail "the API does not work"

echo "== commands for support"
in_one dualguard-server check | has "No problems found" || { in_one dualguard-server check; fail "problems after the setup"; }
in_one dualguard-server user log alice | has "no messages" || fail "messages about a new user"
in_one sh -c 'cd /tmp && dualguard-server user add API --address auto' >/dev/null # the messages of the API look like those of this user
in_one curl -sk -m 5 -X DELETE -H "Authorization: Bearer $token" https://169.254.141.6:8444/v1/users/nobody >/dev/null
in_one dualguard-server user log API --lines 1 | has "tool: DELETE /v1/users/nobody: 404" || { in_one dualguard-server user log API; fail "the log is wrong"; }
in_one dualguard-server user remove API >/dev/null

echo "== commands in the PCLI and GUI"
in_one python3 - <<-'PYTHON' || fail "a command of the plugin has no script"
	import os, yaml
	commands = yaml.safe_load(open("/etc/128technology/plugins/command/128T-dualguard.yaml"))
	for name, command in commands.items():
	    path = command["execution"]["text"]["script"]["path"]
	    assert os.path.basename(path) == name and os.access(path, os.X_OK), name
	assert set(commands) | {"command"} == set(os.listdir("/usr/local/libexec/dualguard"))
PYTHON
run() { in_one /usr/local/libexec/dualguard/dualguard-"$@"; }
says() { local want=$1; shift; run "$@" >"$tmp/out" 2>&1 && grep -q "$want" "$tmp/out" || { cat "$tmp/out"; fail "$*"; }; }
says "No problems found" check
says "no messages" log --user-name alice
says "Failed: .*alice.*not connected" kick --user-name alice
says "Disabled alice" disable --user-name '"alice"'
in_one dualguard-server user list | has "alice.*disabled" || fail "alice is not locked out"
says "Enabled alice" enable --user-name alice
says "has no keys" 2fa --user-name alice
says "Failed: " 2fa-remove --user-name alice --key-id all
says "Failed: .*nobody" disable --user-name nobody
says "Failed: user-name is not valid" log --user-name=--lines

says "Added carol with address" add --user-name carol --address auto
secret=$(sed -n 's/^Secret: *//p' "$tmp/out")
[[ $secret ]] && in_one grep -q "$secret" /etc/dualguard/server.conf || fail "wrong TOTP secret"
grep -q "secret=$secret" "$tmp/out" && grep -q '^PrivateKey = ' "$tmp/out" && grep -q '██████████████' "$tmp/out" || { cat "$tmp/out"; fail "the access is incomplete"; }
in_one sh -c '! find / -xdev -name "carol*" | grep .' || fail "the profile is still on the router"
says "Failed: .*carol.*exists" add --user-name carol --address auto
says "Added dora with address 10.0.0.77" add --user-name dora --address 10.0.0.77/32
in_one dualguard-server user remove dora >/dev/null
says "Failed: address is not valid" add --user-name dora --address=--out
in_one dualguard-server user remove carol >/dev/null
says "Added gina with address" add-basic --user-name gina --address auto
grep -q '^Code = ' "$tmp/out" && grep -q '██████████████' "$tmp/out" && ! grep -q "PrivateKey\|Secret" "$tmp/out" || { cat "$tmp/out"; fail "no one-time code"; }
in_one dualguard-server user list | has "gina" || fail "the device is missing"
in_one dualguard-server user remove gina >/dev/null
says "Failed: user-name is not valid" kick --user-name 'a;b'

# A router without the package of the conductor gets the description of the commands from Salt.
in_one sh -c 'mv /usr/libexec/128T-dualguard /tmp/conductor && mv /etc/128technology/plugins/command/128T-dualguard.yaml /tmp/commands.yaml'
apply $one
in_one cmp /tmp/commands.yaml /etc/128technology/plugins/command/128T-dualguard.yaml || fail "the router does not know the commands"
in_one mv /tmp/conductor /usr/libexec/128T-dualguard
unchanged $one

echo "== a change restarts the server"
pid() { in_one systemctl show -p MainPID --value dualguard-server; }
before=$(pid)
commit $one "$(config "$(advanced Other)")" >/dev/null
apply $one
wait_for in_one dualguard-server status
[[ $(pid) != "$before" ]] || fail "no restart"
in_one dualguard-server user list | has alice || fail "the user is gone"

echo "== networks and tenants for the departments"
before=$(pid)
commit $one "$(config ', "tunnel-subnet": "10.0.0.1/32", "advanced": {"tenant-mapping": [{"subnet": "10.1.21.0/24", "tenant": "sales"}, {"subnet": "10.1.22.0/24", "tenant": "tech"}]}')" >/dev/null
in_one grep -q '"source-address": \["10.1.21.0/24"\]' /tmp/generated.json || fail "no tenant for the department"
apply $one
wait_for in_one dualguard-server status
[[ $(pid) != "$before" ]] || fail "no restart"
says "Added erik with address 10.1.21.1" add --user-name erik --address 10.1.21.0/24
says "Failed: auto needs a network" add --user-name frida --address auto
in_one ip -n dualguard route show dev dg0 | has "^10.1.21.1 " || fail "no route to the user"
in_one ip -n dualguard route show dev dg0 | has "^10.0.0.2 " || fail "no route to a user from before"
in_one dualguard-server user remove erik >/dev/null # does not fit into the next network

echo "== a network for devices without a second factor"
before=$(pid)
commit $one "$(config ', "advanced": {"basic-subnet": ["10.5.0.0/24"], "basic-route": ["10.20.0.0/24"], "tenant-mapping": [{"subnet": "10.5.0.0/24", "tenant": "phones"}]}')" >/dev/null
in_one grep -q '"source-address": \["10.5.0.0/24"\]' /tmp/generated.json || fail "no tenant for the devices"
apply $one
wait_for in_one dualguard-server status
[[ $(pid) != "$before" ]] || fail "no restart"
says "Added gina with address 10.5.0.1" add-basic --user-name gina --address auto
in_one ip -n dualguard route show dev dg0 | has "^10.5.0.1 " || fail "no route to the device"
in_one dualguard-server user remove gina >/dev/null
commit $one "$(config "$(advanced Other)")" >/dev/null
apply $one
wait_for in_one dualguard-server status

echo "== an interrupted update restarts the server later"
unchanged $one
before=$(pid)
in_one sh -c 'printf x >>/var/lib/128technology/plugins/salt/dualguard/dualguard-server' # a new version
in_one salt-call --local --retcode-passthrough --log-level=error state.sls_id "dualguard binary" dualguard saltenv=plugins >"$tmp/salt" 2>&1 ||
	{ cat "$tmp/salt"; fail "the program was not replaced"; }
[[ $(pid) == "$before" ]] || fail "the restart does not come from the rest of the state"
in_one dualguard-server check >"$tmp/check" && fail "check does not see the old program"
grep -q "The program was replaced" "$tmp/check" || { cat "$tmp/check"; fail "wrong problem"; }
apply $one
wait_for in_one dualguard-server status
[[ $(pid) != "$before" ]] || fail "the old version is still running"
unchanged $one

scripts=/etc/128technology/plugins/network-scripts
# script NAME [INTERFACE NAMESPACE ID]: how the SSR calls the scripts
script() {
	local name=$1 interface=${2:-dualguard} namespace=${3:-dualguard} id=${4:-7}
	in_one $scripts/host/$interface/$name --kni-interface=$interface --kni-ip=169.254.141.6 --kni-prefix-length=30 --kni-gateway=169.254.141.5 --namespace=$namespace:$id
}
# appear and vanish INTERFACE: the SSR makes and removes the interface
appear() {
	in_one sh -c "ip link add ssr-$1 type veth peer name $1 && ip address replace 169.254.141.5/30 dev ssr-$1 && ip link set ssr-$1 up"
}
vanish() { in_one sh -c 'ip link delete ssr-'$1' 2>/dev/null || ip link delete ssr'; }
works() { # [INTERFACE NAMESPACE ID]
	local interface=${1:-dualguard} namespace=${2:-dualguard} id=${3:-7}
	wait_for in_one ip netns exec $namespace ip link show dg0
	wait_for in_one dualguard-server status
	[[ $(in_one $scripts/host/$interface/monitoring) == up ]] || fail "monitoring says down"
	in_one ip -n $namespace route | has "^default via 169.254.141.5 dev $interface" || fail "no default route"
	in_one ip netns ls | has "^$namespace (id: $id)" || { in_one ip netns ls; fail "the namespace has a wrong ID"; }
	in_one curl -sk -m 5 -o /dev/null https://169.254.141.6:8444/v1/users || fail "the interface does not work"
	in_one dualguard-server user list | has alice || fail "the user is gone"
}
invocation() { in_one systemctl show -p InvocationID dualguard-server; }

echo "== the namespace is replaced"
in_one ssr-interface /tmp/generated.json node0
script reinit
works

echo "== scripts for a working interface leave the server alone"
before=$(pid)
script init
script reinit
works
[[ $(pid) == "$before" ]] || fail "the server was restarted"
in_one systemctl stop dualguard-server
script reinit
works

echo "== the server waits for the interface"
in_one systemctl stop dualguard-server
script shutdown
in_one ip netns ls | has . && fail "the namespace is still there"
in_one systemctl start --no-block dualguard-server
sleep 2
before=$(invocation)
script startup
in_one ip netns add dg # an empty one must not get in the way
in_one ssr-interface /tmp/generated.json node0
script reinit
works
[[ $(invocation) == "$before" ]] || fail "reinit interrupts a server that waits for the interface"
in_one ip netns delete dg

echo "== a namespace with a wrong ID is replaced"
in_one sh -c 'systemctl stop dualguard-server
	ip -n dualguard link set dualguard netns 1 && ip netns delete dualguard
	ip netns add dualguard && ip netns set dualguard 5 && ip link set dualguard netns dualguard
	systemctl start dualguard-server'
wait_for in_one ip netns exec dualguard ip link show dg0
script reinit
works

echo "== a lost default route comes back"
in_one ip -n dualguard route del default
works
in_one rm /run/dualguard-gateway.dualguard # like after an update
in_one ip -n dualguard route del default
works
in_one ip -n dualguard link set dualguard down # takes the route with it
[[ $(in_one $scripts/host/dualguard/monitoring) == down ]] || fail "monitoring does not notice that the interface is down"
script reinit
works

# Before 1.4.15 the interface was dg, before 1.4.5 also the namespace.
old_names() { # NAMESPACE
	in_one systemctl stop dualguard-server
	in_one ip link delete ssr-dualguard 2>/dev/null || true
	script shutdown dualguard dualguard 2>/dev/null || true
	in_one ssr-interface /tmp/generated.json node0 dg $1
	script reinit dg $1
	in_one systemctl restart dualguard-server
	works dg $1
}
for namespace in dg dualguard; do
	for id in 7 8; do # the new interface can get another ID
		echo "== the names change, namespace $namespace, ID $id, first the new interface"
		old_names $namespace
		script init dg $namespace # the SSR can still call the old scripts
		script reinit dg dualguard # with both names
		works dg dualguard
		old_names $namespace
		appear dualguard
		script init dualguard dualguard $id
		script reinit dg $namespace
		script shutdown dg $namespace
		vanish dg
		in_one $scripts/host/dg/monitoring | has down || fail "the old interface is up"
		script reinit dg $namespace
		script reinit dualguard dualguard $id
		works dualguard dualguard $id
		echo "== the same, first the old interface goes"
		old_names $namespace
		script shutdown dg $namespace
		vanish dg
		appear dualguard
		script startup dualguard dualguard $id
		script init dualguard dualguard $id
		script reinit dualguard dualguard $id
		works dualguard dualguard $id
	done
done
unchanged $one

echo "== links do not lead to the scripts of the SSR"
in_one sh -c 'cd '$scripts'/host/dualguard && ln -sf ../../default/kni_namespace/init reinit && ln -sf shutdown monitoring
	sha256sum ../../default/kni_namespace/* /usr/local/libexec/dualguard-network >/tmp/sums'
apply $one
in_one sh -c 'cd '$scripts'/host/dualguard && ! [ -L reinit ] && ! [ -L monitoring ] && sha256sum -c --quiet /tmp/sums' ||
	fail "a script of the SSR was overwritten"
unchanged $one

data=/var/lib/128technology/plugins/salt/data/dualguard/router.sls
echo "== without data, the server stays"
in_one mv $data /tmp/data
unchanged $one
in_one systemctl is-active --quiet dualguard-server || fail "the server is gone"
in_one mv /tmp/data $data
unchanged $one

echo "== passkeys need a certificate of the administrator"
tls=""
commit $one "$(config ', "passkey": true')" >/dev/null
apply $one may-fail && fail "the state passed without a certificate"
grep -q "tls.key is missing" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }
grep -q "Because passkey is on" "$tmp/salt" || { cat "$tmp/salt"; fail "the reason is missing"; }
in_one python3 - $data <<-'PYTHON' # like the data of a version before the certificates
	import json, sys
	data = json.load(open(sys.argv[1]))
	del data["server"]["WebURL"]
	json.dump(data, open(sys.argv[1], "w"))
PYTHON
apply $one may-fail && fail "the state passed with old data"
grep -q "The conductor can make them" "$tmp/salt" || { cat "$tmp/salt"; fail "the way out is missing"; }

echo "== the conductor makes a certificate"
commit $one "$(config "$(advanced Other)")" >/dev/null
apply $one may-fail && fail "the state passed without a Salt key"
grep -q "did not know the Salt key" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }
in_one sh -c 'cd /etc/128technology && mv dualguard-certificates saved && touch dualguard-certificates'
commit $one "$(config "$(advanced Other)")" >/dev/null
apply $one may-fail && fail "the state passed although the conductor failed"
grep -q "could not make the certificate" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }
in_one sh -c 'cd /etc/128technology && rm dualguard-certificates && mv saved dualguard-certificates'
for box in $one $two; do # the conductor has accepted the router, the SSR keeps the keys like SSH
	docker exec $box sh -c 'mkdir -p /etc/salt/pki/minion /etc/128technology/salt/pki/master/minions && cd /etc/salt/pki/minion &&
		rm -f minion.pem && ssh-keygen -q -t rsa -b 4096 -N "" -f minion.pem &&
		tr -d "\n" <minion.pem.pub >/etc/128technology/salt/pki/master/minions/router'
done
docker exec $two ssh-keygen -q -p -m PEM -N "" -f /etc/salt/pki/minion/minion.pem >/dev/null
commit $one "$(config "$(advanced Other)")" | has -x router || fail "the key was not reported"
apply $one
wait_for in_one dualguard-server status
unchanged $one
[[ $(in_one stat -c %a /etc/dualguard/conductor.key) == 600 ]] || fail "others can read the key"
in_one grep -rq "PRIVATE KEY" /var/lib/128technology/plugins/salt/data && fail "every router can read the key"
api() { # HOST, trusts only the certificate on the conductor
	in_one curl -s -m 5 --cacert /etc/128technology/dualguard-certificates/r1.pem --connect-to $1:8444:169.254.141.6:8444 \
		-H "Authorization: Bearer $token" https://$1:8444/v1/users
}
for host in vpn.example.com 203.0.113.10; do api $host | has '"name":"alice"' || fail "the certificate is not valid for $host"; done

echo "== a new address, without a restart"
before=$(pid)
commit $one "$(config "$(advanced Other)" | sed 's/"endpoint"/"service-address": ["203.0.113.11\/32"], &/')" >/dev/null
apply $one
api 203.0.113.11 | has '"name":"alice"' || fail "the certificate has no new address"
[[ $(pid) == "$before" ]] || fail "a new certificate restarts the server"

in_one python3 - <<-'PYTHON' || fail "wrong addresses of the service"
	import json
	services = [o["value"]["address"] for o in json.load(open("/tmp/generated.json")) if "/service/" in o["path"]]
	assert services == [["203.0.113.11/32", "203.0.113.10/32"]] * 2, services
PYTHON

echo "== an update while the settings are wrong restarts the server later"
now=$(config "$(advanced Other)" | sed 's/"endpoint"/"service-address": ["203.0.113.11\/32"], &/')
commit $one "$(sed 's/"advanced"/"passkey": true, &/' <<<"$now")" >/dev/null
in_one sh -c 'printf x >>/var/lib/128technology/plugins/salt/dualguard/dualguard-server' # a new version
apply $one may-fail && fail "the state passed without a certificate for passkeys"
[[ $(pid) == "$before" ]] || fail "wrong settings restart the server"
commit $one "$now" >/dev/null
apply $one
wait_for in_one dualguard-server status
[[ $(pid) != "$before" ]] || fail "the old version is still running"
unchanged $one

echo "== files in the default place win"
in_one sh -c 'cp /etc/tls/cert.pem /etc/dualguard/tls.certificate && cp /etc/tls/key.pem /etc/dualguard/tls.key'
apply $one
in_one grep -q "WebTLS = /etc/128technology/dualguard/tls.certificate" /etc/dualguard/local.conf || fail "the files are ignored"
in_one rm /etc/dualguard/tls.certificate /etc/dualguard/tls.key
apply $one
docker cp -q $one:/etc/128technology/dualguard-certificates "$tmp/certificates" # both nodes have one conductor
docker cp -q "$tmp/certificates/." $two:/etc/128technology/dualguard-certificates/

echo "== a second node"
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $1; }
node() { # NAME ASSET_ID [BOX] with the address of the box in the configuration
	local ha=""
	[[ -z ${3:-} ]] || ha=', "device-interface": [{"name": "ha", "forwarding": false, "network-interface": [{"name": "ha", "type": "fabric", "address": [{"ip-address": "'$(address $3)'"}]}]}]'
	echo '{"name": "'$1'", "asset-id": "'$2'"'$ha'}'
}
commit $two "$(config "$(advanced Other)" "$(node node0 other), $(node node1 router)")" >/dev/null
apply $two may-fail && fail "the state passed without an address of the other node"
grep -q "do not know the address" "$tmp/salt" || { cat "$tmp/salt"; fail "no explanation"; }
commit $two "$(config "$(advanced Other)" "$(node node0 other $one), $(node node1 router $two)")" >/dev/null
apply $two
in_two ssr-interface /tmp/generated.json node1
in_two ip netns exec dualguard ip address | has 169.254.141.10 || fail "wrong address on the second node"
sleep 3
in_two test ! -e /etc/dualguard/server.conf || fail "the second node has made new keys"
[[ $(in_two /usr/local/libexec/dualguard-state --summary | tail -1) == starting,* ]] || fail "the state is not starting"
in_two dualguard-server check >"$tmp/check" 2>&1 && fail "check passed while the server waits"
grep -q "waiting for the other server" "$tmp/check" || { cat "$tmp/check"; fail "check does not show why it waits"; }
unchanged $two
waiting=$(in_two systemctl show -p MainPID --value dualguard-server)
# The SSR does this every few seconds while monitoring says down.
in_two $scripts/host/dualguard/reinit --kni-interface=dualguard --kni-ip=169.254.141.10 --kni-prefix-length=30 --kni-gateway=169.254.141.9 --namespace=dualguard:7
sleep 1
[[ $(in_two systemctl show -p MainPID --value dualguard-server) == "$waiting" ]] || fail "the SSR restarts a server that waits"
for _ in {1..40}; do in_two dualguard-server status >/dev/null 2>&1 && break; sleep 1; done
in_two dualguard-server status >/dev/null || fail "the second node does not start alone"
[[ $(in_two $scripts/host/dualguard/monitoring) == up ]] || fail "the second node is down without the first one"
unchanged $two
# The first node has the addresses from its installation.
in_one sh -c 'cat >/etc/128technology/global.init' <<<'{"init": {"control": {"node0": {"host": "'$(address $one)'"}, "node1": {"host": "'$(address $two)'"}}}}'
commit $one "$(config "$(advanced Other)" "$(node node0 router), $(node node1 other)")" >/dev/null
apply $one
for box in $one $two; do
	wait_for docker exec $box dualguard-server status
	unchanged $box
done
for box in $one $two; do
	docker exec $box firewall-cmd --permanent --list-rich-rules | has 'port="8446"' || fail "the firewall of $box is closed"
done
in_two dualguard-server user list | has alice || fail "the user is missing on the second node"
in_two sh -c 'cd /tmp && dualguard-server user add bob --address auto' >/dev/null
in_one dualguard-server user list | has bob || fail "the new user is missing on the first node"
in_two dualguard-server user disable bob >/dev/null
in_one dualguard-server user list | has "bob.*disabled" || fail "the first node still lets the user in"
for box in $one $two; do
	docker exec $box dualguard-server check | has "Other server: .*, connected" || { docker exec $box dualguard-server check; fail "check of $box"; }
done
[[ $(in_one cat /etc/dualguard/server.conf | grep PrivateKey) == $(in_two cat /etc/dualguard/server.conf | grep PrivateKey) ]] || fail "different keys"

echo "== one node fails"
docker stop -t 1 $one >/dev/null
in_two dualguard-server user list | has alice || fail "the users are gone"
lost() { { in_two dualguard-server check || true; } | has "no connection to the other server"; }
wait_for lost
[[ $(in_two /etc/128technology/plugins/network-scripts/host/dualguard/monitoring) == up ]] || fail "the second node is down"

echo "== remove"
commit $two "$none" >/dev/null
apply $two
in_two systemctl is-active --quiet dualguard-server && fail "the server still runs"
in_two test ! -e /usr/local/sbin/dualguard-server -a ! -e /usr/local/libexec/dualguard-network -a ! -e $scripts/host/dualguard -a ! -e $scripts/host/dg -a ! -e /usr/local/libexec/dualguard -a -e /etc/128technology/plugins/command/128T-dualguard.yaml -a -e /etc/128technology/dualguard/server.conf || fail "leftovers, or the keys are gone"
unchanged $two

echo "== remove the package"
model="/var/model/plugins/dualguard.yang /var/model/plugins/dualguard.yin /var/plugins/.dualguard.cache
	/var/nodejs/data/presentation/edit/plugins/dualguard.json /var/nodejs/data/presentation/edit/plugins/dualguard-router.json"
others="/etc/ssr-upgrade/external-packages.d/128T-dualguard /var/cache/salt/minion/files/plugins/dualguard/init.sls"
docker start $one >/dev/null
for box in $one $two; do # the SSR makes these copies when it starts
	docker exec $box sh -c 'for f; do mkdir -p "$(dirname "$f")" && echo x >"$f"; done' - $model $others /var/model/plugins/other.yang
done
in_two rpm -e 128T-dualguard
in_two sh -c 'for f; do test ! -e "$f" || { echo "$f"; exit 1; }; done' - $model $others || fail "leftovers of the package"
in_two test -e /var/model/plugins/other.yang || fail "the model of another plugin is gone"
in_one rpm -e 128T-dualguard | has "still in the configuration" || fail "no warning"
in_one sh -c 'for f; do test -e "$f" || exit 1; done' - $model || fail "the model is gone in spite of the configuration"
echo "== passed"
