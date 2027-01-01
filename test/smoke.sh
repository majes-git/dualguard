#!/bin/bash
# Smoke test of the installed client service against test/server on the same
# computer. Works on Linux, macOS and Windows (Git Bash).
# Usage: test/smoke.sh CLIENT SERVER_CLI TEST_SERVER [ADDRESS_OF_THIS_COMPUTER]
# SERVER_CLI and TEST_SERVER are relative to the current directory. The program
# from test/biometric is beside TEST_SERVER.
set -euo pipefail
export LC_ALL=C # the texts of the client depend on the language
client=$1 cli=$PWD/$2 server=$PWD/$3 address=${4:-127.0.0.1} pid=
biometric=${server%/*}/biometric${server#"${server%.exe}"}
tmp=$(mktemp -d)
case $(uname) in
Darwin) commands="/Library/Application Support/dualguard/commands.conf" ;;
Linux) commands=/etc/dualguard/commands.conf ;;
*) commands=/c/ProgramData/dualguard/commands.conf ;;
esac
export DUALGUARD_CONFIG=$tmp/server.conf DUALGUARD_SOCKET=$tmp/none
# A full tunnel that stays would cut off the computer that runs this test.
trap '"$client" down || true; [[ ! -f $tmp/commands.conf ]] || cat "$tmp/commands.conf" >"$commands"; cat "$tmp/log"; kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true; rm -rf "$tmp"' EXIT

"$cli" init --endpoint "$address" --routes 10.99.0.0/24 --dns 10.99.0.1
(cd "$tmp" && "$cli" user add smoke --address auto >/dev/null)
sed -i.bak 's/^SessionLifetime = .*/&\
KeyRenewal = 10s\
ClientCommands = yes\
ClientMetric = 100/' "$DUALGUARD_CONFIG"
serve() { "$server" -config "$DUALGUARD_CONFIG" 2>>"$tmp/log" & pid=$!; sleep 2; }
serve
ended() { # SECONDS REASON, after the server has ended the session
	local start=$SECONDS
	until status=$("$client" status) && grep -q "State: *login required" <<<"$status"; do
		((SECONDS - start < $1)) || { echo "FAILED: the client did not notice the end of its session in $1 seconds"; exit 1; }
		sleep 0.2
	done
	grep -q "$2" <<<"$status" || { echo "FAILED: expected $2, got $status"; exit 1; }
	echo "noticed after about $((SECONDS - start)) s"
}
web() { curl --noproxy '*' -sS --max-time 3 "http://${1:-10.99.0.1}/" | grep hello; }

"$client" import "$tmp/smoke.dgconf"
cp "$commands" "$tmp/commands.conf"
if [[ -n ${MSYSTEM:-} ]]; then
	out=$(cygpath -w "$tmp/ran")
	cat >"$commands" <<-CONF # without a new file, which would have other permissions
		[smoke]
		PreUp = echo PreUp>>"$out"
		PreUp = echo password: hunter2
		PostUp = powershell -Command "\$name=\$env:WIREGUARD_TUNNEL_NAME;Write-Output \"PostUp \$name\"">>"$out"
		PreDown = echo PreDown>>"$out"
		PostDown = echo PostDown>>"$out"
	CONF
else
	cat >"$commands" <<-CONF
		[smoke]
		PreUp = echo PreUp >>"$tmp/ran"
		PreUp = echo password: hunter2
		PostUp = ifconfig %i && echo PostUp dg0 >>"$tmp/ran"
		PreDown = ifconfig %i && echo PreDown >>"$tmp/ran"
		PostDown = echo PostDown >>"$tmp/ran"
	CONF
fi
ran() { [[ $(tr -d '\r' <"$tmp/ran" | tr '\n' ' ') == "$1 " ]] || { echo "FAILED: commands: $(cat "$tmp/ran")"; exit 1; }; }
metric() { # Windows
	[[ -z ${MSYSTEM:-} ]] || powershell -c 'Get-NetIPInterface -InterfaceAlias dg0 | % { "$($_.AddressFamily) $($_.InterfaceMetric)" }; exit (Get-NetIPInterface -InterfaceAlias dg0 | ? InterfaceMetric -ne 100).Count'
}
case $(uname) in
Darwin) log=/var/log/dualguard.log ;;
Linux) log= ;;
*) log=/c/ProgramData/dualguard/service.log ;;
esac
[[ -z $log ]] || head -c 1100000 /dev/zero | tr '\0' '\n' >>"$log" # full, see below
if "$client" up smoke --code 000000; then echo "FAILED: wrong code"; exit 1; fi
"$client" up smoke --code "$("$server" -config "$DUALGUARD_CONFIG" -code)"
web
ran "PreUp PostUp dg0"
if [[ -n $log ]]; then
	[[ $(wc -c <"$log") -lt 1000000 && $(wc -c <"$log.old") -gt 1000000 ]] || { echo "FAILED: no new log file"; ls -l "$log"*; exit 1; }
	grep -q "PostUp" "$log" || { echo "FAILED: nothing in the new log file"; exit 1; }
	[[ $(uname) != Darwin || $(stat -f %Lp "$log" "$log.old" | tr '\n' ' ') == "600 600 " ]] || { echo "FAILED: others can read the log"; exit 1; }
	rm "$log.old"
fi
sleep 2; metric
if [[ $(uname) == Darwin ]]; then scutil --dns | grep -B3 -A3 10.99.0.1; fi
echo "waiting for two key renewals"
sleep 25
web
status=$("$client" status); grep -q "State: *connected" <<<"$status"

echo "the biometrics of this computer instead of a code"
for i in {1..14}; do # until there is a new code
	out=$("$biometric" "$tmp/key" register "$("$server" -config "$DUALGUARD_CONFIG" -code)" 2>&1) && break
	grep -q code_reused <<<"$out" && ((i < 14)) || { echo "FAILED: $out"; exit 1; }
	sleep 5
done
"$client" down; sleep 1
if web 2>/dev/null; then echo "FAILED: still connected"; exit 1; fi
ran "PreUp PostUp dg0 PreDown PostDown"
echo "the steps for the main window"
"$biometric" - log 0 | tee "$tmp/steps"
[[ -z ${MSYSTEM:-} ]] || grep "the metric of the tunnel is 100 (IPv4).*, set by the server" "$tmp/steps" || { echo "FAILED: no metric in the log"; exit 1; }
for step in "smoke:: login with a code from the authenticator app (TOTP)" ":error: the code is wrong" "key exchange with the server is complete" "smoke:output: password: (hidden)" "PreUp: command 2 returned 0" "smoke:: connected" "the tunnel is down"; do
	grep -qF -- "$step" "$tmp/steps" || { echo "FAILED: no step $step"; exit 1; }
done
if grep -q hunter2 "$tmp/steps"; then echo "FAILED: a secret in the steps"; exit 1; fi
cat "$tmp/commands.conf" >"$commands"
if "$biometric" "$tmp/other" up smoke; then echo "FAILED: unknown key"; exit 1; fi
"$biometric" "$tmp/key" up smoke
"$biometric" - log 0 | grep -E "login with (Touch ID|Windows Hello|the biometrics)" || { echo "FAILED: no kind of login in the log"; exit 1; }
web
if "$biometric" "$tmp/other" reset smoke; then echo "FAILED: reset with an unknown key"; exit 1; fi
"$biometric" "$tmp/key" reset smoke | grep -F 'keys before ["touch_id"], after []' || { echo "FAILED: no reset of the second factor"; exit 1; }
web # the session continues
"$client" down; sleep 1
if web 2>/dev/null; then echo "FAILED: still connected"; exit 1; fi
if "$biometric" "$tmp/key" up smoke; then echo "FAILED: the key still works after the reset"; exit 1; fi

echo "everything through the tunnel"
cat >"$tmp/editor.sh" <<'EOF'
file=$1
[[ -n ${MSYSTEM:-} ]] && file=$(cygpath "$1")
sed -i.bak 's|^#Routes.*|Routes=0.0.0.0/0|' "$file"
EOF
export EDITOR="bash $tmp/editor.sh" MSYS2_ENV_CONV_EXCL=EDITOR
"$client" edit smoke
kill $pid; wait $pid || true; serve # a new server accepts the code again
"$client" up smoke --code "$("$server" -config "$DUALGUARD_CONFIG" -code)" | grep "0.0.0.0/0"
web
sleep 2; metric; web
echo "the server ends the session"
echo now >"$DUALGUARD_CONFIG.kick"
ended 4 "the administrator has ended the session"
if web 2>/dev/null; then echo "FAILED: still connected"; exit 1; fi
kill $pid; wait $pid || true; serve
"$client" up smoke --code "$("$server" -config "$DUALGUARD_CONFIG" -code)" >/dev/null
web; sleep 1
echo "the same, but the message is lost"
echo silent >"$DUALGUARD_CONFIG.kick"
ended 60 "the session has ended"
"$client" down; sleep 1
"$client" status
"$client" remove smoke

echo "over TLS, because nobody answers over UDP"
sed 's/^#Fallback.*/Fallback = yes/; s/^SessionLifetime.*/&\
WebListen = :8443/' "$DUALGUARD_CONFIG" >"$tmp/tls.conf"
sed "s|^Endpoint.*|Endpoint = $address:9|; s|^#Routes.*|Routes = 0.0.0.0/0|" "$tmp/smoke.dgconf" >"$tmp/tls.dgconf"
printf '\nFallback = https://%s:8443\n' "$address" >>"$tmp/tls.dgconf"
kill $pid; wait $pid || true
"$server" -config "$tmp/tls.conf" 2>>"$tmp/log" & pid=$!
sleep 2
"$client" import "$tmp/tls.dgconf" "Büro Süd"
"$client" up "Büro Süd" --code "$("$server" -config "$DUALGUARD_CONFIG" -code)" | grep "Server: *$address:8443 (TLS)"
web
sleep 12 # one renewal of the key
web
"$client" down; sleep 1
if web 2>/dev/null; then echo "FAILED: still connected"; exit 1; fi
"$client" remove "Büro Süd"

echo "a common WireGuard server"
kill $pid; wait $pid || true
(cd "$tmp" && exec "$server" -wireguard wg0.conf -endpoint "$address") 2>>"$tmp/wireguard.log" & pid=$!
sleep 2
"$client" import "$tmp/wg0.conf" smoke-wg | grep "ignored: PostUp"
router=
if "$client" on-demand smoke-wg | grep "Current network"; then
	"$client" trust here; router=yes
elif [[ $(uname) != Linux ]]; then
	echo "FAILED: no network"; exit 1
fi
"$client" up smoke-wg | grep "Key exchange: *X25519 + PSK"
web 10.98.0.1
if [[ -n $router ]]; then # also behind a full tunnel
	"$client" on-demand smoke-wg | grep "(trusted)" || { echo "FAILED: does not recognize the router"; exit 1; }
	"$client" forget here; "$client" on-demand off
fi
sleep 5
web 10.98.0.1
status=$("$client" status); grep -q "State: *connected" <<<"$status"
"$client" down; sleep 1
if web 10.98.0.1 2>/dev/null; then echo "FAILED: still connected"; exit 1; fi

echo "export and import of the profiles"
echo "not a good password" | "$client" export "$tmp/export.zip"
if grep -q PrivateKey "$tmp/export.zip"; then echo "FAILED: not encrypted"; exit 1; fi
"$client" remove smoke-wg
if echo wrong | "$client" import "$tmp/export.zip"; then echo "FAILED: wrong password"; exit 1; fi
echo "not a good password" | "$client" import "$tmp/export.zip" | tee "$tmp/imported"
echo "not a good password" | "$client" import "$tmp/export.zip" | tee "$tmp/again"
grep -q "Imported: smoke-wg" "$tmp/imported" && grep -q "Already there: 1" "$tmp/again" || { echo "FAILED: import"; exit 1; }
"$client" remove smoke-wg
if grep -q "refused.*wrong code" "$tmp/log" && grep -q "session ended (logout)" "$tmp/log"; then echo passed; else echo FAILED; exit 1; fi
