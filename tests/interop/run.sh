#!/bin/sh
# usage: run.sh BUMBLE btsim bluehend bluehenctl
# BUMBLE is a Python environment with Bumble installed. `ninja interop` runs this.
set -u
bumble=$1 btsim=$2 daemon=$3 ctl=$4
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
	rm -f "${dir:?}"/*.sock "${dir:?}"/*.peer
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

"$python" "$here/selftest.py" --btsim "$btsim"
result $? "the harness's own checks"

scan_finds "scan finds an LE peer (Bumble controllers)" \
	'^C4:F2:17:1A:1D:BB random le .* bumble-le$' --kind le
scan_finds "scan finds an LE peer (btsim air)" \
	'^C4:F2:17:1A:1D:BB random le .* bumble-le$' --btsim "$btsim" --kind le
# Bumble's controller has no inquiry: a classic peer can only be found over btsim.
scan_finds "scan finds a classic peer (btsim air)" \
	'^02:00:00:00:00:02 public classic .* bumble-classic$' --btsim "$btsim" --kind classic

[ $fails -eq 0 ] || exit 1
