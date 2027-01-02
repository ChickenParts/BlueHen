#!/bin/sh
# usage: test_bluez.sh btsim bluehend bluehenctl dbus_client
# org.bluez on a private D-Bus daemon, against the virtual controller. The system bus
# is never touched.
set -u
btsim=$1 daemon=$2 ctl=$3 client=$4
dir=$(pwd)/test_bluez.$$
mkdir -p "$dir" || exit 1
sim=$dir/sim.sock
addr=unix:path=$dir/bus
export BLUEHEN_CTL=$dir/ctl.sock
export DBUS_SYSTEM_BUS_ADDRESS=$addr
fails=0 sim_pid= daemon_pid= bus_pid= a_pid= b_pid= sig_pid=

cleanup() {
	for p in $a_pid $b_pid $sig_pid $daemon_pid $sim_pid $bus_pid; do kill "$p" 2>/dev/null; done
	wait 2>/dev/null
	rm -f "${dir:?}/bus" "${dir:?}"/*.sock "${dir:?}"/*.log "${dir:?}"/*.out "${dir:?}/bus.conf"
	rm -f "${dir:?}"/state/*/* "${dir:?}"/state/*/.??*
	rmdir "${dir:?}"/state/* "${dir:?}/state" 2>/dev/null
	rmdir "${dir:?}"
}
trap cleanup EXIT

fail() {
	echo "FAIL: $*"
	fails=$((fails + 1))
}
expect() { [ "$1" = "$2" ] || fail "$3: expected '$1', got '$2'"; }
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
bus() { busctl --address="$addr" "$@"; }
call() { bus call org.bluez "$@" 2>&1; }
dev() { echo "/org/bluez/hci0/dev_$1"; }
prop() { bus get-property org.bluez "$1" "org.bluez.$2" "$3" 2>&1; }
setprop() { bus set-property org.bluez /org/bluez/hci0 org.bluez.Adapter1 "$@" 2>&1; }
objects() { bus tree --list org.bluez | grep -c '^/org/bluez/hci0'; }
# busctl prints an error's text, dbus-send its name
expect_text() {
	case $2 in *"$1"*) ;; *) fail "$3: expected '$1', got '$2'" ;; esac
}
error_name() { # path interface.method [args...]
	dbus-send --bus="$addr" --print-reply --dest=org.bluez "$@" 2>&1 | head -1 | awk '{print $2}' | tr -d :
}

cat >"$dir/bus.conf" <<CONF
<busconfig>
  <type>session</type>
  <listen>$addr</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow receive_sender="*"/>
    <allow own="*"/>
  </policy>
</busconfig>
CONF
start_bus() {
	dbus-daemon --config-file="$dir/bus.conf" --nofork --nopidfile >"$dir/bus.log" 2>&1 &
	bus_pid=$!
}
start_btsim() {
	"$btsim" --listen "$sim" --addr 02:00:00:00:00:01 \
		--peer '02:00:00:00:00:11,classic,rssi=-40,cod=0x240418,name=Test Headphones' \
		--peer 'C2:00:00:00:00:12,le,random,rssi=-50,name=Test Keyboard,rsp=0319c10305ff34120102' \
		--peer '02:00:00:00:00:13,classic,le,rssi=-60,cod=0x240414,name=Test Speaker' \
		--peer '02:00:00:00:00:14,le,rssi=-70,namehex=62ff62' &
	sim_pid=$!
}
CLASSIC=$(dev 02_00_00_00_00_11)
LE=$(dev C2_00_00_00_00_12)
BROKEN=$(dev 02_00_00_00_00_14)
H=/org/bluez/hci0

start_bus
start_btsim
"$daemon" --controller "h4:$sim" --ctl "$BLUEHEN_CTL" --state "$dir/state" --bus "$addr" >"$dir/daemon.log" 2>&1 &
daemon_pid=$!
wait_for '^b true' prop $H Adapter1 Powered || { cat "$dir/daemon.log"; exit 1; }
"$client" "$addr" signals >"$dir/signals.out" &
sig_pid=$!
wait_for ready cat "$dir/signals.out"

expect 's "02:00:00:00:00:01"' "$(prop $H Adapter1 Address)" address
expect 's "public"' "$(prop $H Adapter1 AddressType)" "address type"
expect 'b false' "$(prop $H Adapter1 Discovering)" discovering
expect 'b false' "$(prop $H Adapter1 Discoverable)" discoverable
expect 'b false' "$(prop $H Adapter1 Pairable)" pairable
expect 'u 180' "$(prop $H Adapter1 DiscoverableTimeout)" "discoverable timeout"
expect 'as 1 "central"' "$(prop $H Adapter1 Roles)" roles
expect 'as 0' "$(prop $H Adapter1 UUIDs)" "adapter uuids"
expect 1 "$(objects)" "objects before discovery"
expect 'as 1 "Transport"' "$(call $H org.bluez.Adapter1 GetDiscoveryFilters)" filters
expect org.bluez.Error.Failed "$(error_name $H org.bluez.Adapter1.StopDiscovery)" "stop without start"

# two programs discover; it stops only when both have gone
"$client" "$addr" discover >"$dir/a.out" &
a_pid=$!
wait_for started cat "$dir/a.out"
"$client" "$addr" discover >"$dir/b.out" &
b_pid=$!
wait_for started cat "$dir/b.out"
wait_for '^5$' objects
expect 'b true' "$(prop $H Adapter1 Discovering)" discovering
kill $a_pid
wait $a_pid 2>/dev/null
a_pid=
sleep 0.5 # nothing to wait for: the point is that nothing changes
expect 'b true' "$(prop $H Adapter1 Discovering)" "still discovering for the second"
kill $b_pid
wait $b_pid 2>/dev/null
b_pid=
wait_for '^b false' prop $H Adapter1 Discovering

expect 's "Test Headphones"' "$(prop "$CLASSIC" Device1 Name)" "classic name"
expect 's "audio-headphones"' "$(prop "$CLASSIC" Device1 Icon)" "icon from class"
expect 'u 2360344' "$(prop "$CLASSIC" Device1 Class)" class
expect 'n -40' "$(prop "$CLASSIC" Device1 RSSI)" rssi
expect 's "public"' "$(prop "$CLASSIC" Device1 AddressType)" "public type"
expect 's "random"' "$(prop "$LE" Device1 AddressType)" "random type"
expect 'o "/org/bluez/hci0"' "$(prop "$LE" Device1 Adapter)" adapter
expect 's "input-keyboard"' "$(prop "$LE" Device1 Icon)" "icon from appearance"
expect 'q 961' "$(prop "$LE" Device1 Appearance)" appearance
expect 'a{qv} 1 4660 ay 2 1 2' "$(prop "$LE" Device1 ManufacturerData)" "manufacturer data"
expect 'b false' "$(prop "$LE" Device1 Paired)" paired
# busctl escapes bytes outside ASCII as octal
expect 's "b\357\277\275b"' "$(prop "$BROKEN" Device1 Name)" "broken name"
expect_text "No such property" "$(prop "$LE" Device1 TxPower)" "unknown is left out"
expect_text "No such property" "$(prop "$LE" Device1 Class)" "no class for LE"
bus introspect org.bluez "$CLASSIC" | grep -q '^\.Pair  *method' || fail "introspection"
expect 5 "$(dbus-send --bus="$addr" --print-reply --dest=org.bluez / org.freedesktop.DBus.ObjectManager.GetManagedObjects |
	grep -c 'string "org.bluez.\(Adapter1\|Device1\)"')" "managed objects"

for m in Connect Disconnect Pair CancelPairing; do
	expect org.bluez.Error.NotSupported "$(error_name "$LE" org.bluez.Device1.$m)" $m
done
expect org.bluez.Error.NotSupported "$(error_name "$LE" org.bluez.Device1.ConnectProfile string:x)" ConnectProfile
expect_text "not supported" "$(call /org/bluez org.bluez.ProfileManager1 RegisterProfile 'osa{sv}' /p x 0)" RegisterProfile
expect_text "not supported" "$(setprop Discoverable b true)" discoverable
expect_text "not supported" "$(setprop Pairable b true)" pairable
expect "" "$(setprop Discoverable b false)" "discoverable false"
expect "" "$(setprop DiscoverableTimeout u 30)" "set timeout"
expect 'u 30' "$(prop $H Adapter1 DiscoverableTimeout)" "timeout kept"
expect_text "Read only" "$(setprop Discovering b true)" "read only"
expect_text "Invalid arguments" "$(setprop Powered s yes)" "wrong type"
expect org.freedesktop.DBus.Error.UnknownMethod "$(error_name $H org.bluez.Adapter1.Nonsense)" "unknown method"
expect org.freedesktop.DBus.Error.UnknownMethod "$(error_name "$(dev 00_00_00_00_00_00)" org.bluez.Device1.Pair)" "no such object"

expect "" "$(call /org/bluez org.bluez.AgentManager1 RegisterAgent os /agent NoInputNoOutput)" "register agent"

# filters
expect_text "Invalid arguments" "$(call $H org.bluez.Adapter1 SetDiscoveryFilter 'a{sv}' 1 Transport s wifi)" "bad transport"
expect_text "Only Transport" "$(bus call -- org.bluez $H org.bluez.Adapter1 SetDiscoveryFilter 'a{sv}' 1 RSSI n -60 2>&1)" "other key"
# what bluetoothctl sends for "scan le"
expect "" "$(call $H org.bluez.Adapter1 SetDiscoveryFilter 'a{sv}' 2 UUIDs as 0 Transport s le)" "no UUIDs"
expect_text "Only Transport" "$(call $H org.bluez.Adapter1 SetDiscoveryFilter 'a{sv}' 1 UUIDs as 1 180f)" "a UUID"
expect_text "Invalid arguments" "$(call $H org.bluez.Adapter1 SetDiscoveryFilter 'a{sv}' 1 UUIDs s 180f)" "bad UUIDs"
expect "" "$(call $H org.bluez.Adapter1 SetDiscoveryFilter 'a{sv}' 0)" "empty filter"

# removing a device
expect_text "Does Not Exist" "$(call $H org.bluez.Adapter1 RemoveDevice o "$(dev 00_00_00_00_00_00)")" "remove unknown"
expect "" "$(call $H org.bluez.Adapter1 RemoveDevice o "$BROKEN")" "remove"
wait_for "InterfacesRemoved $BROKEN" cat "$dir/signals.out"
expect 4 "$(objects)" "after removal"

# a filter for one transport: the removed LE-only device does not come back
"$client" "$addr" discover bredr >"$dir/a.out" &
a_pid=$!
wait_for started cat "$dir/a.out"
wait_for 'discovering=on' "$ctl" status
sleep 0.5
expect 4 "$(objects)" "classic only"
kill $a_pid
wait $a_pid 2>/dev/null
a_pid=
wait_for '^b false' prop $H Adapter1 Discovering

# off
expect "" "$(setprop Powered b false)" "power off"
wait_for '^b false' prop $H Adapter1 Powered
expect org.bluez.Error.NotReady "$(error_name $H org.bluez.Adapter1.StartDiscovery)" "discover while off"
expect "" "$(setprop Powered b true)" "power on"
wait_for '^b true' prop $H Adapter1 Powered
grep -q "PropertiesChanged $H\$" "$dir/signals.out" || fail "no PropertiesChanged"
grep -q "InterfacesAdded $CLASSIC" "$dir/signals.out" || fail "no InterfacesAdded"

# the bus goes away and comes back
"$client" "$addr" discover >"$dir/a.out" &
a_pid=$!
wait_for started cat "$dir/a.out"
kill $bus_pid
wait $bus_pid 2>/dev/null
kill $a_pid $sig_pid 2>/dev/null
wait $a_pid $sig_pid 2>/dev/null
a_pid= sig_pid=
wait_for 'discovering=off' "$ctl" status
start_bus
wait_for '^b true' prop $H Adapter1 Powered
"$client" "$addr" signals >"$dir/signals.out" &
sig_pid=$!
wait_for ready cat "$dir/signals.out"

# pulled out while discovering
"$client" "$addr" discover >"$dir/a.out" &
a_pid=$!
wait_for started cat "$dir/a.out"
wait_for '^[45]$' objects
kill $sim_pid
wait $sim_pid 2>/dev/null
wait_for "InterfacesRemoved $H\$" cat "$dir/signals.out"
expect 0 "$(objects)" "after unplug"
kill -0 $daemon_pid || fail "daemon died"
start_btsim
wait_for '^b true' prop $H Adapter1 Powered
expect 'b false' "$(prop $H Adapter1 Discovering)" "replugged, not discovering"

kill $daemon_pid
wait $daemon_pid
expect 0 $? "exit status"
daemon_pid=
[ $fails -eq 0 ] || { echo "--- daemon log"; cat "$dir/daemon.log"; exit 1; }
echo "test_bluez: ok"
