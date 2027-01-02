#!/bin/sh
# usage: run.sh BUMBLE btsim bluehend bluehenctl l2cap_host ssp_host
# BUMBLE is a Python environment with Bumble installed. `ninja interop` runs this.
set -u
bumble=$1 btsim=$2 daemon=$3 ctl=$4 host=$5 ssp=$6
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
	rm -f "${dir:?}"/*.log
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
		"$daemon" --controller "h4:$dir/hci.sock" --ctl "$BLUEHEN_CTL" --no-dbus >"$dir/daemon.log" 2>&1 &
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
	mkfifo "$dir/peer.in"
	exec 3<>"$dir/peer.in"
	# shellcheck disable=SC2086
	"$python" "$here/peer.py" --listen "$dir/hci.sock" --btsim "$btsim" --kind classic "$@" \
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
	sed -e 's/"\(link_key\|value\)": "\{0,1\}[0-9a-f]*"\{0,1\}/"\1": "(hidden)"/g' "$dir/peer.log" "$dir/daemon.log"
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
		if peer_start $popts; then
			# shellcheck disable=SC2086
			"$ssp" "h4:$dir/hci.sock" pair 02:00:00:00:00:02 $hopts --peer-log "$dir/peer.log" \
				--peer-input "$dir/peer.in" --key "$dir/our.key" >"$dir/daemon.log" 2>&1 && ok=0
		fi
	else
		# the peer calls once we listen
		# shellcheck disable=SC2086
		if peer_start $popts --initiate 02:00:00:00:00:01 --pair; then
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

[ $fails -eq 0 ] || exit 1
