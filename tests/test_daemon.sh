#!/bin/sh
# usage: test_daemon.sh btsim bluehend bluehenctl fd_exec
# The daemon against the virtual controller, driven through bluehenctl.
set -u
btsim=$1 daemon=$2 ctl=$3 fd_exec=$4
dir=test_daemon.$$
mkdir -p "$dir" || exit 1
sim=$dir/sim.sock
export BLUEHEN_CTL=$dir/ctl.sock
fails=0 sim_pid= daemon_pid= scan_pid=

cleanup() {
	for p in $scan_pid $daemon_pid $sim_pid; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	rm -f "${dir:?}"/*.sock "${dir:?}"/*.log "${dir:?}"/state/*/* "${dir:?}"/state/*/.??*
	rmdir "${dir:?}"/state/* "$dir/state" 2>/dev/null
	rmdir "$dir"
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	fails=$((fails + 1))
}
expect() { [ "$1" = "$2" ] || fail "$3: expected '$1', got '$2'"; }
# wait_for PATTERN command...: until the command's output has a matching line
wait_for() {
	pat=$1
	shift
	n=0
	while ! "$@" 2>/dev/null | grep -q -- "$pat"; do
		n=$((n + 1))
		if [ $n -gt 150 ]; then
			fail "never saw '$pat' from $*; last: $("$@" 2>&1)"
			return 1
		fi
		sleep 0.1
	done
}
start_btsim() {
	"$btsim" --listen "$sim" --addr 02:00:00:00:00:01 \
		--peer '02:00:00:00:00:11,classic,rssi=-40,cod=0x240414,name=Test Speaker' \
		--peer 'C2:00:00:00:00:12,le,random,rssi=-50,name=Test Keyboard' \
		--peer '02:00:00:00:00:13,classic,le,rssi=-60,cod=0x240418,name=Test Headphones' \
		--peer '02:00:00:00:00:14,le,rssi=-70,namehex=62ff62' &
	sim_pid=$!
}

# no controller yet: the daemon waits for it
"$daemon" --controller "h4:$sim" --ctl "$BLUEHEN_CTL" --state "$dir/state" --no-dbus >"$dir/daemon.log" 2>&1 &
daemon_pid=$!
wait_for '^adapter=none$' "$ctl" status
expect 600 "$(stat -c %a "$BLUEHEN_CTL")" "control socket mode"
expect "error: no adapter" "$("$ctl" scan 1 2>&1)" "scan without adapter"
start_btsim
wait_for 'powered=on' "$ctl" status
expect "adapter=hci0 address=02:00:00:00:00:01 powered=on discovering=off devices=0" \
	"$("$ctl" status | sed 's/ resets=.*//')" status

out=$("$ctl" scan 2)
expect 4 "$(echo "$out" | wc -l)" "devices found"
echo "$out" | grep -q '^02:00:00:00:00:11 public classic -40 Test Speaker$' || fail "classic line: $out"
echo "$out" | grep -q '^C2:00:00:00:00:12 random le -50 Test Keyboard$' || fail "le line: $out"
echo "$out" | grep -q '^02:00:00:00:00:13 public classic,le -60 Test Headphones$' || fail "dual line: $out"
echo "$out" | grep -q "^02:00:00:00:00:14 public le -70 b$(printf '\357\277\275')b\$" || fail "broken name: $out"
wait_for 'discovering=off' "$ctl" status
expect 4 "$("$ctl" list | wc -l)" "list"

# a scanning program that goes away stops the scan, unless another still wants it
"$ctl" scan 60 >/dev/null &
scan_pid=$!
wait_for 'discovering=on' "$ctl" status
"$ctl" scan 1 >/dev/null
wait_for 'discovering=on' "$ctl" status
kill $scan_pid
wait $scan_pid 2>/dev/null
scan_pid=
wait_for 'discovering=off' "$ctl" status

"$ctl" power off
wait_for 'powered=off' "$ctl" status
expect "error: not powered" "$("$ctl" scan 1 2>&1)" "scan while off"
"$ctl" power on
wait_for 'powered=on' "$ctl" status

# pulled out during a scan: the adapter and devices go, the daemon stays, replug works
"$ctl" scan 60 >/dev/null &
scan_pid=$!
wait_for 'discovering=on' "$ctl" status
kill $sim_pid
wait $sim_pid 2>/dev/null
wait_for '^adapter=none$' "$ctl" status
expect 0 "$("$ctl" list | wc -l)" "devices after unplug"
kill $scan_pid
wait $scan_pid 2>/dev/null
scan_pid=
start_btsim
wait_for 'powered=on' "$ctl" status
wait_for 'discovering=off' "$ctl" status
expect 4 "$("$ctl" scan 2 | wc -l)" "devices after replug"

# switched off and replugged: the adapter comes back, still off, and can be switched on
"$ctl" power off
wait_for 'powered=off' "$ctl" status
kill $sim_pid
wait $sim_pid 2>/dev/null
wait_for '^adapter=none$' "$ctl" status
start_btsim
wait_for 'address=02:00:00:00:00:01 powered=off' "$ctl" status
"$ctl" power on
wait_for 'powered=on' "$ctl" status

expect "error: unknown command" "$("$ctl" frobnicate 2>&1)" "bad command"
expect "error: bad duration" "$("$ctl" scan 0 2>&1)" "bad duration"

# no addresses or names in the log
grep -E '([0-9A-Fa-f]{2}:){5}|Test' "$dir/daemon.log" && fail "log names a device"

kill $daemon_pid
wait $daemon_pid
expect 0 $? "exit status"
daemon_pid=
[ -e "$BLUEHEN_CTL" ] && fail "control socket left behind"

# --trace shows the packets; stopping ends with the scan off and a reset
"$daemon" --controller "h4:$sim" --ctl "$BLUEHEN_CTL" --state "$dir/state" --no-dbus --trace >"$dir/trace.log" 2>&1 &
daemon_pid=$!
wait_for 'powered=on' "$ctl" status
"$ctl" scan 60 >/dev/null &
scan_pid=$!
wait_for 'discovering=on' "$ctl" status
kill $daemon_pid
wait $daemon_pid
expect 0 $? "exit status while scanning"
daemon_pid=
wait $scan_pid 2>/dev/null
scan_pid=
expect "< 01 03 0c 00" "$(grep '^<' "$dir/trace.log" | tail -1)" "last command"

# a channel handed over as a descriptor: used, and left reset
"$fd_exec" "$sim" 7 "$daemon" --controller fd:7 --ctl "$BLUEHEN_CTL" --state "$dir/state" --no-dbus --trace >"$dir/fd.log" 2>&1 &
daemon_pid=$!
wait_for 'powered=on' "$ctl" status
expect 4 "$("$ctl" scan 2 | wc -l)" "devices over a descriptor"
kill $daemon_pid
wait $daemon_pid
expect 0 $? "exit status with a descriptor"
daemon_pid=
expect "< 01 03 0c 00" "$(grep '^<' "$dir/fd.log" | tail -1)" "last command over a descriptor"

# nobody can open it again: when it closes, the daemon ends
"$fd_exec" "$sim" 7 "$daemon" --controller fd:7 --ctl "$BLUEHEN_CTL" --state "$dir/state" --no-dbus >"$dir/fd.log" 2>&1 &
daemon_pid=$!
wait_for 'powered=on' "$ctl" status
kill $sim_pid
wait $sim_pid 2>/dev/null
sim_pid=
# ends() waits for the daemon and expects it to have failed, saying why
ends() {
	n=0
	while kill -0 $daemon_pid 2>/dev/null && [ $n -le 150 ]; do
		n=$((n + 1))
		sleep 0.1
	done
	if kill -0 $daemon_pid 2>/dev/null; then
		fail "$1: the daemon goes on"
		kill $daemon_pid
	fi
	wait $daemon_pid
	expect 1 $? "$1: exit status"
	daemon_pid=
	grep -q "$2" "$dir/fd.log" || fail "$1: says $(cat "$dir/fd.log")"
	[ -e "$BLUEHEN_CTL" ] && fail "$1: control socket left behind"
}
ends "channel closed" '^bluehend: fd:7: .*cannot be opened again; ending$'

# and one that was never there
"$daemon" --controller fd:9 --ctl "$BLUEHEN_CTL" --state "$dir/state" --no-dbus >"$dir/fd.log" 2>&1 9>&- &
daemon_pid=$!
ends "no such descriptor" '^bluehend: fd:9: .*; ending$'

[ $fails -eq 0 ] || { echo "--- daemon log"; cat "$dir/daemon.log"; exit 1; }
echo "test_daemon: ok"
