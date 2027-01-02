#!/bin/sh
# usage: run.sh BUMBLE btsim bluehend bluehenctl l2cap_host ssp_host smp_host svc_host dev_host
# BUMBLE is a Python environment with Bumble installed. `ninja interop` runs this.
set -u
bumble=$1 btsim=$2 daemon=$3 ctl=$4 host=$5 ssp=$6 smp=$7 svc=$8 dev=$9
here=$(cd "$(dirname "$0")" && pwd)
python=$bumble/bin/python
export PYTHONDONTWRITEBYTECODE=1
if ! "$python" -c 'import bumble' 2>/dev/null; then
	echo "interop: $python cannot import bumble; set -DBLUEHEN_BUMBLE to an environment that has it" >&2
	exit 1
fi
dir=interop.$$
mkdir -p "$dir" || exit 1
export BLUEHEN_CTL=$dir/ctl.sock
fails=0 peer_pid= daemon_pid=

stop() {
	for p in $daemon_pid $peer_pid; do
		kill "$p" 2>/dev/null
		wait "$p" 2>/dev/null
	done
	daemon_pid= peer_pid=
	# the logs too: the next peer truncates its own only once it runs, and an old "ready" in
	# it would be taken for its word
	rm -f "${dir:?}"/*.sock "${dir:?}"/*.peer "${dir:?}"/*.log "${dir:?}"/*.in "${dir:?}"/*.key
}
cleanup() {
	stop
	rm -f "${dir:?}"/*.log "${dir:?}"/state/*/* "${dir:?}"/state/*/.??*
	rmdir "${dir:?}"/state/* "${dir:?}/state" 2>/dev/null
	rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# wait_for PATTERN command...: until the command's output has a matching line, or 10 s
wait_for() {
	pat=$1
	shift
	n=0
	while ! "$@" 2>/dev/null | grep -q -- "$pat"; do
		n=$((n + 1))
		[ $n -le 100 ] || return 1
		sleep 0.1
	done
}

result() { # ok name
	if [ "$1" = 0 ]; then
		echo "PASS $2"
	else
		echo "FAIL $2"
		fails=$((fails + 1))
	fi
}

# scan_finds NAME PATTERN peer-options...: the daemon's scan reports the Bumble peer
scan_finds() {
	name=$1 pattern=$2
	shift 2
	"$python" "$here/peer.py" --listen "$dir/hci.sock" "$@" </dev/null >"$dir/peer.log" 2>&1 &
	peer_pid=$!
	ok=1
	if wait_for '"ready"' cat "$dir/peer.log"; then
		"$daemon" --controller "h4:$dir/hci.sock" --ctl "$BLUEHEN_CTL" --state "$dir/state" --no-dbus >"$dir/daemon.log" 2>&1 &
		daemon_pid=$!
		if wait_for 'powered=on' "$ctl" status; then
			out=$("$ctl" scan 3 2>&1)
			echo "$out" | grep -q -- "$pattern" && ok=0
		else
			out="the daemon's adapter never came up: $("$ctl" status 2>&1)"
		fi
	else
		out='the peer never became ready'
	fi
	result $ok "$name"
	if [ $ok != 0 ]; then
		echo "$out"
		cat "$dir/peer.log" "$dir/daemon.log" 2>/dev/null
	fi
	stop
}

# l2cap NAME PEER-OPTIONS HOST-ARGS WANT...: l2cap_host against the peer. HOST-ARGS is
# "client ADDR" or "le ADDR"; every WANT must be a line of the peer's output.
l2cap() {
	name=$1 popts=$2 hargs=$3
	shift 3
	# shellcheck disable=SC2086
	"$python" "$here/peer.py" --listen "$dir/hci.sock" $popts </dev/null >"$dir/peer.log" 2>&1 &
	peer_pid=$!
	ok=1
	if wait_for '"ready"' cat "$dir/peer.log"; then
		# shellcheck disable=SC2086
		"$host" "h4:$dir/hci.sock" $hargs >"$dir/daemon.log" 2>&1 && ok=0
		for want; do
			wait_for "$want" cat "$dir/peer.log" || ok=1
		done
	fi
	result $ok "$name"
	if [ $ok != 0 ]; then
		cat "$dir/peer.log" "$dir/daemon.log" 2>/dev/null
	fi
	stop
}

# l2cap_called NAME: the peer calls us, opens PSM 1 and has its data echoed
l2cap_called() {
	"$python" "$here/peer.py" --listen "$dir/hci.sock" --btsim "$btsim" --kind classic \
		--l2cap-echo-to 02:00:00:00:00:01 </dev/null >"$dir/peer.log" 2>&1 &
	peer_pid=$!
	ok=1
	if wait_for '"ready"' cat "$dir/peer.log"; then
		"$host" "h4:$dir/hci.sock" serve >"$dir/daemon.log" 2>&1 &
		daemon_pid=$!
		wait_for '"l2cap_done"' cat "$dir/peer.log" && wait_for '^closed 2$' cat "$dir/daemon.log" &&
			grep -q '"l2cap_done", "ok": true' "$dir/peer.log" && ok=0
	fi
	result $ok "$1"
	if [ $ok != 0 ]; then
		cat "$dir/peer.log" "$dir/daemon.log" 2>/dev/null
	fi
	stop
}

"$python" "$here/selftest.py" --btsim "$btsim"
result $? "the harness's own checks"

scan_finds "scan finds an LE peer (Bumble controllers)" \
	'^C4:F2:17:1A:1D:BB random le .* bumble-le$' --kind le
scan_finds "scan finds an LE peer (btsim air)" \
	'^C4:F2:17:1A:1D:BB random le .* bumble-le$' --btsim "$btsim" --kind le
# Bumble's controller has no inquiry: a classic peer can only be found over btsim.
scan_finds "scan finds a classic peer (btsim air)" \
	'^02:00:00:00:00:02 public classic .* bumble-classic$' --btsim "$btsim" --kind classic

l2cap "l2cap: we open a channel to the peer (btsim air)" \
	"--btsim $btsim --kind classic --l2cap-serve" 'client 02:00:00:00:00:02' \
	'"l2cap_open"' '"l2cap_closed"'
l2cap_called "l2cap: the peer opens a channel to us (btsim air)"
# Over LE on btsim only: Bumble's controller files data from a central with a public
# address under its random one, and drops it.
l2cap "l2cap: ATT channel and parameter update over LE (btsim air)" \
	"--btsim $btsim --kind le --l2cap-params" 'le C4:F2:17:1A:1D:BB' '"l2cap_params", "ok": true'

# ---- classic pairing ----
# The peer's input is a fifo that we hold open, so that it does not end.
peer_start() {
	kind=$1
	shift
	mkfifo "$dir/peer.in"
	exec 3<>"$dir/peer.in"
	# shellcheck disable=SC2086
	"$python" "$here/peer.py" --listen "$dir/hci.sock" --btsim "$btsim" --kind "$kind" "$@" \
		<"$dir/peer.in" >"$dir/peer.log" 2>&1 &
	peer_pid=$!
	wait_for '"ready"' cat "$dir/peer.log"
}
peer_end() {
	exec 3>&-
	stop
}
# Logs for a failure, without the keys and numbers the peer prints.
show_logs() {
	sed -e 's/"\(link_key\|value\|ltk\|ltk_central\|ltk_peripheral\|irk\)": "\{0,1\}[0-9a-f]*"\{0,1\}/"\1": "(hidden)"/g' "$dir/peer.log" "$dir/daemon.log"
}

# pairing NAME pair|serve "PEER-OPTIONS" "HOST-OPTIONS" same|none WANT...
# Every WANT must be a whole line of our output. With "same" the peer must hold the key we
# hold; with "none" we must have none.
pairing() {
	name=$1 role=$2 popts=$3 hopts=$4 key=$5
	shift 5
	ok=1
	if [ "$role" = pair ]; then
		# shellcheck disable=SC2086
		if peer_start classic $popts; then
			# shellcheck disable=SC2086
			"$ssp" "h4:$dir/hci.sock" pair 02:00:00:00:00:02 $hopts --peer-log "$dir/peer.log" \
				--peer-input "$dir/peer.in" --key "$dir/our.key" >"$dir/daemon.log" 2>&1 && ok=0
		fi
	else
		# the peer calls once we listen
		# shellcheck disable=SC2086
		if peer_start classic $popts --initiate 02:00:00:00:00:01 --pair; then
			# shellcheck disable=SC2086
			"$ssp" "h4:$dir/hci.sock" serve $hopts --peer-log "$dir/peer.log" \
				--peer-input "$dir/peer.in" --key "$dir/our.key" >"$dir/daemon.log" 2>&1 && ok=0
		fi
	fi
	for want; do
		grep -qx -- "$want" "$dir/daemon.log" || ok=1
	done
	keys=none
	if [ -s "$dir/our.key" ]; then
		keys=different
		wait_for '"event": "key"' cat "$dir/peer.log" && grep -qF -f "$dir/our.key" "$dir/peer.log" && keys=same
		name="$name: keys $([ $keys = same ] && echo equal || echo different)"
	fi
	[ "$keys" = "$key" ] || ok=1
	result $ok "$name"
	[ $ok = 0 ] || show_logs
	peer_end
}

# Bumble can be DisplayYesNo (numbers are compared), keyboard only (it types our passkey,
# or we type its) and no input, no output (just works); it pairs with a PIN when it has no
# Simple Pairing; with --refuse its user says no. Both directions each.
ok_auth='pair ok encrypted=1 authenticated=1 sc=1 type=8'
ok_just='pair ok encrypted=1 authenticated=0 sc=1 type=7'
again_auth='secure ok encrypted=1 authenticated=1 sc=1 type=8'
again_just='secure ok encrypted=1 authenticated=0 sc=1 type=7'
pairing "ssp: we pair, both compare" pair "--io yesno" "" same 'ask compare' 'numbers equal' "$ok_auth" "$again_auth"
pairing "ssp: we are paired, both compare" serve "--io yesno" "" same 'ask compare' 'numbers equal' "$ok_auth"
pairing "ssp: we pair without Secure Connections" pair "--io yesno --sc 0" "" same \
	'pair ok encrypted=1 authenticated=1 sc=0 type=5' 'secure ok encrypted=1 authenticated=1 sc=0 type=5'
pairing "ssp: we pair, the peer types our passkey" pair "--io keyboard" "" same 'ask show-passkey' "$ok_auth" "$again_auth"
pairing "ssp: we are paired, the peer types our passkey" serve "--io keyboard" "" same 'ask show-passkey' "$ok_auth"
pairing "ssp: we pair, we type the peer's passkey" pair "--io yesno" "--io keyboard" same 'ask type-passkey' "$ok_auth"
pairing "ssp: we are paired, we type the peer's passkey" serve "--io yesno" "--io keyboard" same \
	'ask type-passkey' "$ok_auth"
pairing "ssp: we pair, just works" pair "--io none" "" same "$ok_just" "$again_just"
pairing "ssp: we are paired, just works" serve "--io none" "" same 'ask allow' "$ok_just"
pairing "ssp: we pair, the peer refuses" pair "--io yesno --refuse" "" none 'pair refused-there encrypted=0'
pairing "ssp: we are paired, the peer refuses" serve "--io yesno --refuse" "" none 'pair refused-there encrypted=0'
ok_pin='pair ok encrypted=1 authenticated=0 sc=0 type=0'
pairing "pin: we pair" pair "--pin 4071" "--pin 4071" same 'ask type-pin' "$ok_pin" \
	'secure ok encrypted=1 authenticated=0 sc=0 type=0'
pairing "pin: we are paired" serve "--pin 4071" "--pin 4071" same 'ask type-pin' "$ok_pin"
pairing "pin: the PINs differ" pair "--pin 4071" "--pin 1111" none 'pair refused-there encrypted=0'

# ---- LE pairing ----
# le_pairing NAME pair|serve "PEER-OPTIONS" "HOST-OPTIONS" keys|none WANT...
# Every WANT must be a whole line of our output. With "keys" the peer must hold every key
# we hold, under the name that says whose it is; with "none" we must have none.
le_pairing() {
	name=$1 role=$2 popts=$3 hopts=$4 key=$5
	shift 5
	ok=1
	if [ "$role" = pair ]; then
		# shellcheck disable=SC2086
		if peer_start le $popts; then
			# shellcheck disable=SC2086
			"$smp" "h4:$dir/hci.sock" pair C4:F2:17:1A:1D:BB $hopts --peer-log "$dir/peer.log" \
				--peer-input "$dir/peer.in" --key "$dir/our.key" >"$dir/daemon.log" 2>&1 && ok=0
		fi
	else
		# The peer calls us, so we must be advertising before it starts.
		# shellcheck disable=SC2086
		if peer_start le $popts --initiate "${initiate:-02:00:00:00:00:01}" --pair; then
			# shellcheck disable=SC2086
			"$smp" "h4:$dir/hci.sock" serve $hopts --peer-log "$dir/peer.log" \
				--peer-input "$dir/peer.in" --key "$dir/our.key" >"$dir/daemon.log" 2>&1 && ok=0
		fi
	fi
	for want; do
		grep -qx -- "$want" "$dir/daemon.log" || ok=1
	done
	keys=none
	if [ -s "$dir/our.key" ]; then
		keys=keys
		wait_for '"event": "key"' cat "$dir/peer.log" || keys=different
		while IFS= read -r line; do
			grep -qF -- "$line" "$dir/peer.log" || keys=different
		done <"$dir/our.key"
		name="$name: keys $([ $keys = keys ] && echo equal || echo different)"
	fi
	[ "$keys" = "$key" ] || ok=1
	[ -z "$also" ] || $also || ok=1
	also=
	result $ok "$name"
	[ $ok = 0 ] || show_logs
	peer_end
}
also= # something more that le_pairing checks, once

# Every ability of Bumble's against every one of ours, with and without Secure
# Connections, in both roles. Authenticated (someone in the middle would be noticed) as
# Table 2.8 of Vol 3 Part H says.
authenticated() { # initiator responder sc
	case "$1,$2" in
	*none*) echo 0 ;;
	*keyboard*) echo 1 ;; # a passkey: keyboard, or keyboard-display
	display,display | display,yesno | yesno,display) echo 0 ;;
	yesno,yesno) echo "$3" ;; # numbers to compare, which only Secure Connections has
	*) echo 1 ;;
	esac
}
caps='display yesno keyboard none keyboard-display'
for sc in 1 0; do
	with=$([ $sc = 1 ] && echo "Secure Connections" || echo "legacy")
	for ours in $caps; do
		for theirs in $caps; do
			# neither can show a number: both people type one they agree on
			pk=
			[ "$ours,$theirs" != keyboard,keyboard ] || pk='--passkey 314159'
			a=$(authenticated "$ours" "$theirs" $sc)
			# We are central. Legacy: Bumble as peripheral then answers with the key
			# we gave it and not its own (2.4.4.2 says its own), so the link is lost.
			again="secure ok encrypted=1 authenticated=$a sc=1 key_size=16"
			[ $sc = 1 ] || again='secure lost encrypted=0'
			le_pairing "smp: $with, we pair, $ours with $theirs" pair "--io $theirs --sc $sc $pk" \
				"--io $ours $pk" keys "pair ok encrypted=1 authenticated=$a sc=$sc key_size=16" "$again"
			a=$(authenticated "$theirs" "$ours" $sc)
			le_pairing "smp: $with, we are paired, $ours with $theirs" serve "--io $theirs --sc $sc $pk" \
				"--io $ours $pk" keys "pair ok encrypted=1 authenticated=$a sc=$sc key_size=16" \
				'reconnected status=0 encrypted=1 key_size=16'
		done
	done
done
le_pairing "smp: legacy because we offer no more, we pair" pair "--io none" "--io none --sc 0" keys \
	'pair ok encrypted=1 authenticated=0 sc=0 key_size=16'
le_pairing "smp: legacy because we offer no more, we are paired" serve "--io yesno" "--io yesno --sc 0" keys \
	'pair ok encrypted=1 authenticated=0 sc=0 key_size=16' 'reconnected status=0 encrypted=1 key_size=16'
# Our controller has no public address: we connect, pair and are found again with a static
# random one, which is what Bumble must see and keep.
us=C7:55:54:53:52:0A
saw_us() {
	grep -q "\"event\": \"connection\", \"address\": \"$us\"" "$dir/peer.log"
}
for sc in 1 0; do
	again='secure ok encrypted=1 authenticated=1 sc=1 key_size=16'
	[ $sc = 1 ] || again='secure lost encrypted=0' # Bumble's answer to legacy, as above
	also=saw_us
	le_pairing "smp: sc=$sc, we pair from a static address" pair "--io keyboard --sc $sc --no-public-address" \
		"--io display --static $us" keys "pair ok encrypted=1 authenticated=1 sc=$sc key_size=16" "$again"
	also=saw_us initiate=$us/random
	le_pairing "smp: sc=$sc, we are paired under a static address" serve \
		"--io keyboard --sc $sc --no-public-address" "--io display --static $us" keys \
		"pair ok encrypted=1 authenticated=1 sc=$sc key_size=16" 'reconnected status=0 encrypted=1 key_size=16'
	initiate=
done

for sc in 1 0; do
	le_pairing "smp: sc=$sc, we pair, the peer refuses" pair "--io yesno --sc $sc --refuse" "" none \
		'pair refused-there encrypted=0'
	# its person types no passkey
	le_pairing "smp: sc=$sc, we are paired, the peer refuses" serve "--io keyboard --sc $sc --refuse" \
		"--io display" none 'pair refused-there encrypted=0'
done
# Its person says the numbers differ. Bumble gives "Confirm Value Failed" as the reason,
# not "Numeric Comparison Failed" (3.5.5), so we cannot know that a person said no.
le_pairing "smp: we are paired, the peer says the numbers differ" serve "--io yesno --refuse" "" none \
	'pair failed encrypted=0'

# ---- services ----
# services NAME "PEER-OPTIONS" "HOST-ARGS" HOST-WANT PEER-WANT
# What svc_host printed about the peer (its lines but ready, up and down) must be
# HOST-WANT, and what the peer reported about us (its sdp_ and gatt_ events) PEER-WANT,
# both exactly.
services() {
	name=$1 popts=$2 hargs=$3 want=$4 peer_want=$5
	ok=1
	case $hargs in
	serve*) # we listen before the peer calls
		# shellcheck disable=SC2086
		"$python" "$here/peer.py" --listen "$dir/hci.sock" --btsim "$btsim" $popts \
			--initiate 02:00:00:00:00:01 --browse </dev/null >"$dir/peer.log" 2>&1 &
		peer_pid=$!
		if wait_for '"ready"' cat "$dir/peer.log"; then
			# shellcheck disable=SC2086
			"$svc" "h4:$dir/hci.sock" $hargs >"$dir/daemon.log" 2>&1 && ok=0
			wait_for '"browsed"' cat "$dir/peer.log" || ok=1
		fi
		;;
	*)
		# shellcheck disable=SC2086
		"$python" "$here/peer.py" --listen "$dir/hci.sock" --btsim "$btsim" $popts </dev/null >"$dir/peer.log" 2>&1 &
		peer_pid=$!
		if wait_for '"ready"' cat "$dir/peer.log"; then
			# shellcheck disable=SC2086
			"$svc" "h4:$dir/hci.sock" $hargs >"$dir/daemon.log" 2>&1 && ok=0
		fi
		;;
	esac
	got=$(grep -v -e '^ready$' -e '^up$' -e '^down ' "$dir/daemon.log" 2>/dev/null)
	[ "$got" = "$want" ] || ok=1
	got=$(grep -e '"event": "sdp_' -e '"event": "gatt_' "$dir/peer.log" 2>/dev/null)
	[ "$got" = "$peer_want" ] || ok=1
	result $ok "$name"
	if [ $ok != 0 ]; then
		cat "$dir/peer.log" "$dir/daemon.log" 2>/dev/null
	fi
	stop
}
u16() { printf 'uuid 0000%s-0000-1000-8000-00805f9b34fb\n' "$@"; }
numbered() { # first last
	n=$1
	while [ "$n" -le "$2" ]; do
		printf 'uuid f0000000-0000-4000-8000-0000000000%02x\n' "$n"
		n=$((n + 1))
	done
}
own=12345678-1234-5678-1234-56789abcdef0
long='bumble-le with a name that takes several reads'

services "sdp: we browse, a few services and the identification" "--kind classic --offer few" \
	"sdp 02:00:00:00:00:02" "$(u16 1200 110b 110e 110f)
uuid $own
count 5
id 1 004c 200e 0102
result 0" ''
services "sdp: we browse more services than we keep, in several responses" "--kind classic --offer many" \
	"sdp 02:00:00:00:00:02" "$(u16 1200; numbered 0 30)
count 32 cut
id 1 004c 200e 0102
result 0" ''
services "sdp: we browse a device with no public browse group" "--kind classic --offer nobrowse" \
	"sdp 02:00:00:00:00:02" "$(u16 1101)
count 1
result 0" ''
services "gatt: we browse, with the name, appearance and PnP ID" "--kind le --offer few" \
	"gatt C4:F2:17:1A:1D:BB" "$(u16 1801 1800 180a 180f)
uuid $own
count 5
id 2 046d b023 0007
name $long
appearance 03c2
result 0" ''
services "gatt: we browse more services than we keep, 23 bytes at a time" "--kind le --offer many --att-mtu 23" \
	"gatt C4:F2:17:1A:1D:BB" "$(u16 1801 1800 180a; numbered 0 28)
count 32 cut
id 2 046d b023 0007
name $long
appearance 03c2
result 0" ''

# Bumble reads the error code of an SDP_ERROR_RSP as little-endian; every field of SDP is
# big-endian (Core 6.0 Vol 3 Part B 4), so its 512 is our 0x0002, invalid record handle.
sdp_of_us='{"event": "sdp_handles", "handles": [0, 65536]}
{"event": "sdp_found", "record": {"0000": 0, "0001": ["1000"], "0005": ["1002"], "0200": [256], "0201": 0}}
{"event": "sdp_found", "record": {"0000": 65536, "0001": ["1200"], "0005": ["1002"], "0200": 259, "0201": 7531, "0202": 582, "0203": 259, "0204": 1, "0205": 2}}
{"event": "sdp_attributes", "record": {"0001": ["1200"], "0200": 259, "0201": 7531, "0202": 582, "0203": 259}}
{"event": "sdp_unknown_handle", "error": 512}'
services "sdp: the peer browses us" "--kind classic" "serve sdp" '' "$sdp_of_us"
services "sdp: the peer browses us, 48 bytes at a time" "--kind classic --browse-mtu 48" "serve sdp" '' "$sdp_of_us"

# "BlueHen interop host, with a name too long for one response", and a computer
gatt_of_us='{"event": "gatt_service", "uuid": "1800", "characteristics": [["2a00", 2, "426c756548656e20696e7465726f7020686f73742c20776974682061206e616d6520746f6f206c6f6e6720666f72206f6e6520726573706f6e7365"], ["2a01", 2, "8000"]]}
{"event": "gatt_service", "uuid": "1801", "characteristics": []}
{"event": "gatt_write", "error": 3}'
services "gatt: the peer browses us, 23 bytes at a time" "--kind le" "serve le" '' "$gatt_of_us"
services "gatt: the peer browses us with a large MTU" "--kind le --browse-mtu 517" "serve le" '' \
	'{"event": "gatt_mtu", "mtu": 517}
'"$gatt_of_us"

# ---- the daemon's service: pair, restart, reconnect, and a peer that forgets ----
# dev_host is the service without its front ends. The peer stays; the daemon is started
# anew for each step, so what it does second and third it knows from its key store.
dev_run() { # output-file steps...
	out=$1
	shift
	"$dev" "h4:$dir/hci.sock" "$dir/state" "$@" >"$dir/$out" 2>&1
}
# The key we keep for the peer is one the peer said it has; only whether it is is shown.
kept_key_equal() { # key-name
	key=$(sed -n "s/^$1=//p" "$dir"/state/*/*-p* "$dir"/state/*/*-random 2>/dev/null)
	[ -n "$key" ] && grep -qF -- "$key" "$dir/peer.log"
}
state_clear() {
	rm -f "${dir:?}"/state/*/* "${dir:?}"/state/*/.??*
	rmdir "${dir:?}"/state/* "${dir:?}/state" 2>/dev/null
}
dev_done() { # ok name
	result "$1" "$2"
	[ "$1" = 0 ] || {
		show_logs
		cat "$dir"/dev.* 2>/dev/null
	}
	rm -f "${dir:?}"/dev.*
	state_clear
	peer_end
}
# daemon_service NAME KIND PEER-NAME PEER-ADDR KEY "PEER-OPTIONS"
daemon_service() {
	name=$1 kind=$2 peer_name=$3 addr=$4 key=$5 popts=$6
	ok=1
	# shellcheck disable=SC2086
	if peer_start "$kind" $popts && dev_run dev.1 pair "$peer_name" &&
		grep -q "^pair err=0 result=0 asked=[0-9]* address=$addr bonded=1 connected=1\$" "$dir/dev.1" &&
		kept_key_equal "$key"; then
		ok=0
	fi
	result $ok "$name: pair, and the bond is kept"
	if [ $ok = 0 ]; then
		pairings=$(grep -c '"event": "paired"' "$dir/peer.log")
		dev_run dev.2 connect "$addr" &&
			grep -q "^connect err=0 result=0 asked=0 address=$addr bonded=1 connected=1\$" "$dir/dev.2" || ok=1
		[ "$(grep -c '"event": "key"' "$dir/peer.log")" = 1 ] || ok=1
		result $ok "$name: the daemon starts again and reconnects, nothing asked"
	fi
	dev_done $ok "$name: done"
}
forgotten() { # NAME KIND PEER-NAME PEER-ADDR "PEER-OPTIONS"
	name=$1 kind=$2 peer_name=$3 addr=$4 popts=$5
	ok=1
	# shellcheck disable=SC2086
	if peer_start "$kind" $popts --forget && dev_run dev.1 pair "$peer_name" &&
		grep -q "^pair err=0 " "$dir/dev.1"; then
		# a lost key, reported as such (-EKEYREJECTED, no key there), the bond kept
		dev_run dev.2 connect "$addr"
		grep -q "^connect err=-129 result=5 asked=0 address=$addr bonded=1 connected=0\$" "$dir/dev.2" && ok=0
	fi
	dev_done $ok "$name: the peer forgets us, and we say so and keep the bond"
}

# The peer stops answering at a step of the pairing: it fails, nothing is kept, and the
# daemon ends all the same.
silent() { # KIND PEER-NAME STEP [PEER-OPTION...]
	ok=1
	kind=$1 peer_name=$2 step=$3
	shift 3
	if peer_start "$kind" --io yesno --silent-after "$step" "$@"; then
		dev_run dev.1 pair "$peer_name"
		grep -q '"event": "silent"' "$dir/peer.log" &&
			grep -q "^pair err=-[0-9]* result=[0-9]* asked=[0-9]* address=[0-9A-F:]* bonded=0 " "$dir/dev.1" &&
			! ls "$dir"/state/*/*-p* "$dir"/state/*/*-random >/dev/null 2>&1 && ok=0
	fi
	dev_done $ok "daemon, $kind: the peer goes silent after $step, and nothing is kept"
}
for step in connect io confirm; do
	silent classic bumble-classic $step
done
for step in connect smp-request smp-random smp-check ltk; do
	silent le bumble-le $step
done
silent le bumble-le smp-confirm --sc 0 # only legacy pairing sends the peer a Confirm

daemon_service "daemon, classic" classic bumble-classic 02:00:00:00:00:02 link_key "--io yesno"
daemon_service "daemon, LE" le bumble-le C4:F2:17:1A:1D:BB ltk "--io yesno"
daemon_service "daemon, LE with a private address" le bumble-le C4:F2:17:1A:1D:BB ltk "--io yesno --privacy"
forgotten "daemon, classic" classic bumble-classic 02:00:00:00:00:02 "--io yesno"
forgotten "daemon, LE" le bumble-le C4:F2:17:1A:1D:BB "--io yesno"

# The peer calls a daemon that has started again.
ok=1
if peer_start classic --io yesno && dev_run dev.1 pair bumble-classic; then
	"$dev" "h4:$dir/hci.sock" "$dir/state" wait 02:00:00:00:00:02 >"$dir/dev.2" 2>&1 &
	daemon_pid=$!
	# it calls until we are there
	n=0
	while [ $n -lt 50 ] && kill -0 "$daemon_pid" 2>/dev/null; do
		echo 'call 02:00:00:00:00:01' >&3
		sleep 0.5
		n=$((n + 1))
	done
	wait "$daemon_pid" && grep -q '^wait err=0 result=0 asked=0 .* bonded=1 connected=1$' "$dir/dev.2" && ok=0
	daemon_pid=
fi
dev_done $ok "daemon, classic: the bonded peer calls us after a restart"

[ $fails -eq 0 ] || exit 1
