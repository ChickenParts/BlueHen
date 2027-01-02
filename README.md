# BlueHen

A Bluetooth host stack for Linux and hobby operating systems. It runs in userspace, and its protocol code can also be built into a kernel. Classic Bluetooth and Bluetooth Low Energy.

Status: early. It finds classic and LE devices and offers them through a command line and the discovery part of `org.bluez` ([docs/ORG_BLUEZ.md](docs/ORG_BLUEZ.md)). The daemon can pair, remember, connect and reconnect devices, but neither front end offers that yet. The design is in [docs/DESIGN.md](docs/DESIGN.md).

## Build

CMake, Ninja and a C23 compiler; OpenSSL 3 (libcrypto), which the protocol code itself does not use; libdbus for the D-Bus front end.

    cmake --preset debug
    ninja -C build check    # tests, with address and undefined-behavior sanitizers
    ninja -C build mutate   # switches off each bounds check in turn; a test must fail
    build/fuzz_adv -max_total_time=60    # clang only; build/fuzz_{l2cap,smp,sdp,att} too

## Try it without hardware

    build/btsim --listen sim.sock --peer '02:00:00:00:00:11,classic,le,name=Headphones' &
    build/bluehend --controller h4:sim.sock --ctl ctl.sock --no-dbus &
    build/bluehenctl --ctl ctl.sock scan 5

Bonded devices and their keys are kept in `/var/lib/bluehen`, or in `--state DIR`: a directory of the daemon's user that nobody else may write to. Without one it still finds devices, but bonds nothing. `--no-pin` refuses the PIN pairing of devices older than Bluetooth 2.1.

With a real controller on Linux, take it down first and use `--controller linux:hci0` (needs `CAP_NET_ADMIN`). This has not been tried on hardware yet.
