#!/bin/sh
# The SSR calls this as init, startup, shutdown, reinit and monitoring in the
# directory with the name of the interface. The unit of the server calls it by its
# own name: "wait" for the interface, and "run" the server in the same namespace.
#
# Up to 1.4.14 the interface was named dg, up to 1.4.4 also the namespace. When a
# commit changes a name, the SSR can keep the old interface for a while, can have
# both of them, and can call these scripts in any order. So the server goes where
# the interface is, and the scripts of the old one leave the new one alone.
interfaces="dualguard dg" # the new names come first
namespaces="dualguard dg"
default=/etc/128technology/plugins/network-scripts/default/kni_namespace
unit=dualguard-server

has() { ip -n "$1" link show dev "$2" >/dev/null 2>&1; }

has_id() { ip netns list | grep -qx "$1 (id: $2)"; }

# find [INTERFACE...] sets namespace and interface.
find() {
	for interface in ${*:-$interfaces}; do
		for namespace in $namespaces; do
			! has $namespace $interface || return 0
		done
	done
	return 1
}

command=$(basename "$0")
case $command:$1 in
dualguard-network:wait)
	for _ in $(seq 60); do
		! find || exit 0
		sleep 1
	done
	echo "The interface ${interfaces%% *} is missing."
	exit 1
	;;
dualguard-network:run)
	find || exit
	exec ip netns exec $namespace /usr/local/sbin/dualguard-server run
	;;
dualguard-network:*)
	echo "usage: $command wait|run" >&2
	exit 2
	;;
esac

own=$(basename "$(dirname "$0")")
gateway_file=/run/dualguard-gateway.$own
for other in $interfaces; do
	[ $other = "$own" ] || break
done

# Without the default route, packets arrive, but no answer leaves. The SSR sets the
# route only in init, and it is lost when the interface goes down.
route() {
	[ -z "$(ip -n $namespace route show default 2>/dev/null)" ] || return 0
	# Before the first init after an update, the gateway is not known. The
	# conductor gives the SSR the address before that of the server.
	gateway=$(cat $gateway_file 2>/dev/null) ||
		gateway=$(ip -n $namespace -o -4 address show dev $own |
			awk '{ split($4, a, "[./]"); print a[1] "." a[2] "." a[3] "." a[4] - 1; exit }')
	ip -n $namespace route replace default via "$gateway" dev $own 2>/dev/null
}

works() {
	# A restart of the server removes dg0 for a moment, so look again.
	for delay in 1 1 0; do
		! { find $own && has $namespace dg0 && route; } || return 0
		sleep $delay
	done
	return 1
}

# A server without a configuration waits for the other node before it sets up dg0.
waits() {
	pid=$(cat /run/dualguard-server/waiting 2>/dev/null) &&
		[ "$pid" = "$(systemctl show -p MainPID --value $unit)" ] &&
		find $own && [ "$(ip netns identify "$pid")" = $namespace ]
}

# stop_server also remembers that it has to start again.
running=
stop_server() {
	! systemctl is-active --quiet $unit || running=yes
	systemctl stop $unit
}

init() {
	target= id=
	for argument; do
		case $argument in
		--namespace=*:*) target=${argument#*=} id=${target##*:} target=${target%:*} ;;
		--namespace=*) target=${argument#*=} ;;
		--kni-gateway=*) echo "${argument#*=}" >$gateway_file ;;
		esac
	done
	# The script of the SSR finds the interface only outside of the namespaces, or in
	# the right one. It does not notice when the namespace has another ID than the SSR
	# expects. In both cases it has to start afresh. The server must not keep the old
	# namespace alive, because that can block the ID. So can an empty one with the
	# other name.
	for namespace in $namespaces; do
		if [ $namespace = "$target" ]; then
			[ -n "$id" ] && [ -e /run/netns/$namespace ] || continue
			! has_id $namespace "$id" || continue
		else
			has $namespace $own || has $namespace $other || has_id $namespace "$id" || continue
		fi
		stop_server
		for interface in $interfaces; do
			ip -n $namespace link set $interface netns 1 2>/dev/null
		done
		ip netns delete $namespace
		for _ in 1 2 3 4 5; do # the kernel frees the ID a little later
			ip netns list-id | grep -q "^nsid $id " || break
			sleep 1
		done
	done
	$default/init "$@"
	result=$?
	[ -z "$running" ] || systemctl start --no-block $unit
	return $result
}

# Whether the SSR has already replaced this interface.
replaced() { [ $own != "${interfaces%% *}" ] && find $other; }

case $command in
monitoring)
	# The SSR takes the interface down when this prints "down". With two nodes, the
	# other one then gets the clients.
	if works; then echo up; else echo down; fi
	exit
	;;
startup) exec $default/startup "$@" ;;
esac

exec 9>/run/dualguard-network.lock
flock -w 30 9
case $command in
init) replaced || init "$@" ;;
reinit)
	# The SSR calls this when the interface has been down for ten seconds. That
	# happens after the first commit, when the interface is older than these scripts.
	! replaced || exit 0
	init "$@" || exit
	systemctl is-enabled --quiet $unit || exit 0
	# A server that waits for the interface goes on by itself. A restart would
	# make it wait from the beginning, each time the SSR calls this.
	[ "$(systemctl is-active $unit)" != activating ] || exit 0
	# The server also survives when only the interface was down.
	works || waits || systemctl restart --no-block $unit
	;;
shutdown)
	# The script of the SSR deletes the namespace with all that is in it, but the
	# other interface can already be there.
	if find $other; then
		! find $own || ip -n $namespace link set $own netns 1
		exit
	fi
	# The SSR can call this with the old name of the namespace.
	if find $own; then
		for argument; do
			shift
			case $argument in
			--namespace=*:*) argument=--namespace=$namespace:${argument##*:} ;;
			--namespace=*) argument=--namespace=$namespace ;;
			esac
			set -- "$@" "$argument"
		done
	fi
	$default/shutdown "$@"
	;;
esac
