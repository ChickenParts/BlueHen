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
- `run.sh` runs the above, has `bluehend` find a Bumble peer of each kind, and has
  `l2cap_host` open and answer a channel on PSM 1 and take an LE peripheral's request for
  other connection parameters. It then pairs `ssp_host` with Bumble in both directions
(numeric comparison, passkey either way, just works, refusal, PIN), authenticates again
with the bond, and checks that both ends hold the same link key, printing only whether they
do.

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
- LE pairing without Secure Connections: Bumble as central starts encryption with another
  key than Bumble as peripheral answers with, so a reconnection between two of them fails.
