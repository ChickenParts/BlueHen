# Interoperability tests

[Bumble](https://github.com/google/bumble) is a Bluetooth stack written independently of
this one. Here it plays the other device. It is optional: `ninja check` needs neither
Python nor Bumble.

    python3 -m venv ~/bumble && ~/bumble/bin/pip install bumble==0.0.236
    cmake --preset debug -DBLUEHEN_BUMBLE=$HOME/bumble
    ninja -C build interop

## The files

- `peer.py` is the peer; `peer.py --help` lists its options. It prints one line of JSON
  per event.
- `selftest.py` checks the harness: Bumble pairs with Bumble, over Bumble's virtual
  controllers and over two `btsim` controllers, and `--refuse`, `--forget` and
  `--silent-after` are shown to do what they say.
- `l2cap_host.c` is our stack up to L2CAP, without the daemon.
- `ssp_host.c` is our stack up to classic pairing. It also plays the person: it compares
  the number both sides show and types the peer's passkey by reading `peer.py`'s output,
  and has the peer type ours by writing its input. It never prints a key, PIN or passkey.
- `smp_host.c` is our stack up to LE pairing, as central or advertising peripheral, playing
  the person the same way. It never prints a key or passkey.
- `svc_host.c` is our stack up to SDP and GATT: it browses the peer and prints what it
  found, or waits to be browsed.
- `run.sh` runs the above, has `bluehend` find a Bumble peer of each kind, and has
  `l2cap_host` open and answer a channel on PSM 1 and take an LE peripheral's request for
  other connection parameters. It then pairs `ssp_host` with Bumble in both directions
(numeric comparison, passkey either way, just works, refusal, PIN), authenticates again
with the bond, and checks that both ends hold the same link key, printing only whether they
do. Then it pairs `smp_host` with Bumble over LE: every ability against every ability,
  with and without Secure Connections, in both roles, then a reconnection with the stored
  keys; and refusals. Bumble's keys are compared with ours, and only whether they are equal
  printed. Last, `svc_host` browses a Bumble peer with services of each kind, more than it
keeps in one case and with small packets in another, and Bumble browses `svc_host`, over
SDP and over GATT; both sides' results are compared line for line.

`dev_host.c` is the daemon's service, device manager and key store and all, without its front
ends. `run.sh` has it pair with a Bumble peer of each kind (LE also under a private address)
and, started anew, reconnect from its key store with nothing asked; has a peer forget its
key, which must be reported with the bond kept; and has the bonded classic peer call it.

**Keys that `peer.py` prints are test keys.** They come from pairings with virtual
controllers. Do not use `peer.py` with a real device you care about: it writes the keys
to its output.

## What runs where

Bumble's virtual controller (0.0.236) has no inquiry, no PIN pairing and no classic
encryption, and it pairs again where a controller would ask the host for a stored link
key. Anything that needs one of these runs over `btsim` (`--btsim`), which also means the
controller behind the stack under test is ours, and only the host at the other end is
Bumble's. LE discovery, connection, pairing and encryption also run on Bumble's
controllers alone.

## Where Bumble needs help

- Its controller files data from a central with a public address under the central's
  random one, and drops it: the LE channel case runs on `btsim` only.
- A bonded peer's all-zero IRK makes Bumble scan for a private address before it connects;
  `peer.py` connects to the address it is given.
- LE pairing without Secure Connections: each side gives the other a key, and a central
  that comes back must use the one the peripheral gave (Core 6.0 Vol 3 Part H 2.4.4.2; the
  one the central gave is for a reconnection with the roles reversed, 2.4.2.3). Bumble as
  central does. Bumble as peripheral answers with the key the central gave, so when we are
  central the reconnection fails with a wrong key: `run.sh` expects that, having checked
  that both ends hold both keys.
- It reads the error code of an SDP_ERROR_RSP as little-endian, where SDP is big-endian
  (Core 6.0 Vol 3 Part B 4): `run.sh` expects its 512 for our 0x0002.
- When its person says that two numbers differ, Bumble gives "Confirm Value Failed" as
  the reason rather than "Numeric Comparison Failed" (3.5.5).
