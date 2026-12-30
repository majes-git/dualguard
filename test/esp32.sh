#!/bin/bash
# Tests the firmware for the ESP32-C3 in the emulator, with the driver of the
# client: test/esp32.sh. Needs docker and go.
# The emulator has the RSA, HMAC and signature units and the eFuses, but no USB.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${IDF_IMAGE:-espressif/idf:v5.5.7} name=dualguard-esp32 port=${PORT:-5655}
tmp=$(mktemp -d)
trap 'docker rm -f $name >/dev/null 2>&1; rm -rf "$tmp"' EXIT
chmod 755 "$tmp"

fail() { echo "FAIL: $*" >&2; exit 1; }

firmware=$(QEMU=1 DIST=$tmp firmware/esp32c3/build.sh)

new() { # a stick that comes from the factory, with 4 MB of flash
	head -c 4M /dev/zero | tr '\0' '\377' >"$tmp/flash"
	dd if="$firmware" of="$tmp/flash" conv=notrunc status=none
	head -c 1024 /dev/zero >"$tmp/efuse"
	# the MAC address, and version 0.3 of the chip
	printf '\4\3\2\1\0\254\0\0\0\0\0\0\0\0\014' | dd of="$tmp/efuse" bs=1 seek=24 conv=notrunc status=none
	chmod 666 "$tmp"/{flash,efuse}
}

plug() {
	unplug
	docker run -d --rm --name $name -p "127.0.0.1:$port:5555" -v "$tmp:/stick" --entrypoint bash "$image" -c '
		exec /opt/esp/tools/qemu-riscv32/*/qemu/bin/qemu-system-riscv32 -M esp32c3 -nographic -monitor none -gdb tcp::1234 \
			-drive file=/stick/flash,if=mtd,format=raw \
			-drive file=/stick/efuse,if=none,format=raw,id=efuse -global driver=nvram.esp32c3.efuse,property=drive,value=efuse \
			-global driver=timer.esp32c3.timg,property=wdt_disable,value=true \
			-serial tcp::5555,server,nowait' >/dev/null
	for _ in {1..40}; do
		[[ $(ask 1 INFO 2>/dev/null) == *"OK version"* ]] && return
		sleep 0.25
	done
	fail "the firmware does not start"
}

unplug() { docker rm -f $name >/dev/null 2>&1 || true; }

ask() { # SECONDS REQUEST
	local line
	exec 5<>"/dev/tcp/127.0.0.1/$port" || return 1
	printf '\nDG1 test %s\n' "$2" >&5
	while read -r -t "$1" -u 5 line; do
		case $line in "DG1 test OK"* | "DG1 test ERR"*) echo "${line#DG1 test }"; break ;; esac
	done
	exec 5>&-
}

expect() { # REQUEST PATTERN
	local answer
	answer=$(ask 40 "$1")
	[[ $answer == $2 ]] || fail "$1: $answer"
}

# Cuts the power when the firmware reaches a function while it creates a key.
cut_power() { # FUNCTION
	docker exec $name bash -c '/opt/esp/tools/riscv32-esp-elf-gdb/*/riscv32-esp-elf-gdb/bin/riscv32-esp-elf-gdb -nx -batch \
		-ex "target remote :1234" -ex "hbreak $1" -ex "shell touch /tmp/ready" -ex continue -ex "shell touch /tmp/reached" -ex "shell sleep 60" /elf' - "$1" >"$tmp/gdb.log" 2>&1 &
	for _ in {1..40}; do docker exec $name test -e /tmp/ready && break; sleep 0.25; done
	ask 1 "GENERATE 2048 BURN-EFUSE" >/dev/null
	for _ in {1..80}; do docker exec $name test -e /tmp/reached && break; sleep 0.25; done
	docker exec $name test -e /tmp/reached || { cat "$tmp/gdb.log"; fail "$1 was not reached"; }
	docker kill $name >/dev/null
	sleep 0.5
}

echo "== driver of the client"
new; plug
ESP32_QEMU=127.0.0.1:$port go test -count=1 -run 'TestESP32Firmware$' ./internal/hwkey
expect INFO "OK * key=3072 slots=4 storage=ok"

echo "== a new firmware keeps the key"
key=$(ask 5 PUBKEY)
unplug
dd if="$firmware" of="$tmp/flash" conv=notrunc status=none
plug
[[ -n $key && $(ask 5 PUBKEY) == "$key" ]] || fail "another key"
expect "SIGN $(printf 1 | sha256sum | cut -c1-64)" "OK signature=*"

echo "== wrong requests"
expect "GENERATE 3072 BURN-EFUSE" "ERR exists"
expect "GENERATE 3072" "ERR not-confirmed"
expect "GENERATE 1024 BURN-EFUSE" "ERR bad-request"
expect "SIGN 1234" "ERR bad-request"
expect "SIGN $(printf 'x%.0s' {1..64})" "ERR bad-request"
expect NOTHING "ERR unknown-command"
[[ -z $(ask 2 "INFO $(printf "x%.0s" {1..300})") ]] || fail "too long"

echo "== all places used up"
for slots in 3 2 1 0; do expect "GENERATE 2048 BURN-EFUSE REPLACE" "OK key=2048 slots=$slots"; done
expect "GENERATE 2048 BURN-EFUSE REPLACE" "ERR no-slots"
expect "SIGN $(printf 1 | sha256sum | cut -c1-64)" "OK signature=*"

echo "== loss of power before the eFuses are burnt"
new; plug
docker cp firmware/esp32c3/build-qemu/dualguard-key.elf $name:/elf >/dev/null
cut_power esp_efuse_write_key
plug
expect INFO "OK * key=0 slots=6 storage=ok"

echo "== loss of power after that"
docker cp firmware/esp32c3/build-qemu/dualguard-key.elf $name:/elf >/dev/null
cut_power adopt
plug
expect INFO "OK * key=2048 slots=5 storage=ok"
expect "SIGN $(printf 1 | sha256sum | cut -c1-64)" "OK signature=*"
echo OK
