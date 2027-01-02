# BlueHen: design

Status: design. Nothing here is built yet. **[check]** marks something believed but not yet verified.

## 1. What it is and why

BlueHen is everything in a Bluetooth system above the raw controller: finding devices, connecting, pairing, and the services on top (keyboards, mice, headphones, phones). It normally runs as an ordinary process, and its protocol code can also be built into a kernel. It is for Linux and for hobby operating systems that want Bluetooth without writing a stack.

### Goals

- Classic Bluetooth and Low Energy both work, as equals. Neither is added on later.
- A normal desktop experience: the desktop's Bluetooth window finds, pairs, connects and removes devices, and they reconnect by themselves.
- Use what the system offers: threads, `epoll`, `eventfd`, `timerfd`. Portability comes from small replaceable parts, not from using less.
- A new system works with the supplied parts, or adds its own.
- Hostile radio input cannot do more than end the daemon, and the daemon runs without root.

### Non-goals

- Downloading firmware to controllers. Whatever provides the controller does that first.
- Requiring anything in a kernel. Used as a daemon, it only needs the kernel to pass raw packets.
- Linux's Bluetooth sockets, or running BlueZ itself.
- Qualification or certification.

### What would make this a failure

- Shared code that only really works on one system.
- A stack that passes its own tests and fails with real devices, because one author misread the specification on both sides of the test.
- Code derived from Linux, BlueZ or another GPL stack.

## 2. What a system has to provide

- A way to send and receive whole HCI packets, or a serial line that carries them.
- A C library with C11 threads or pthreads, a monotonic clock, and one of `epoll`, `kqueue`, `poll` or `select`.
- A source of random numbers and OpenSSL, or something else behind the same small interface.
- In a kernel: the same, as callbacks, and no C library beyond four memory functions.
- For keyboards and audio: somewhere to send input events and sound.

## 3. Approaches

1. **A library with a supplied runtime, and a daemon built on it. Chosen.** Protocol code is separate from system code inside one repository. The supplied runtime covers the usual systems.
2. **One daemon with ports inside.** Fewer pieces at first, but system assumptions spread into protocol code and each new system costs more.
3. **Port an existing stack.** Less to write, but less control over how well classic Bluetooth works and over how it fits small systems.

## 4. Structure

```
 desktop, PipeWire       bluehenctl, other systems
        | D-Bus                 | local socket
 +------+-----------------------+--------------------------+
 | bluehend                                                |
 |   front ends:  org.bluez        control socket          |
 |   policy, key store, reconnection                       |
 |   ------------------------ libbluehen ----------------- |
 |   profiles:  HID   A2DP/AVRCP   HFP   OBEX   GATT        |
 |   protocols: L2CAP  SDP  RFCOMM  ATT  SMP  AVDTP        |
 |   controller core (classic + LE)                        |
 |   runtime:   loop, threads, clock, random               |
 |   transports: Linux, H4 stream, or a port's own         |
 +------+--------------------------------------------------+
        | raw HCI packets                 (userspace above)
      kernel
```

### Repository layout

```
include/bluehen/     public headers
src/core/            controller core
src/proto/           l2cap, sdp, rfcomm, att, smp, avdtp, avctp
src/profile/         hid, hogp, a2dp, avrcp, hfp, gatt, obex
src/codec/           sbc
src/rt/              runtime: loop, threads, clock, random
src/transport/       one file per transport
src/port/            audio and input connections, one file each
daemon/              bluehend, org.bluez front end, control socket
tools/               bluehenctl, btsim, capture tool
tests/
```

Written in C23, built with CMake and Ninja.

### The one structural rule

Files in `core`, `proto`, `profile` and `codec` get packets and the current time as arguments and hand packets back. They make no system calls. Everything in `rt`, `transport`, `port` and `daemon` may use anything the system has.

The same files can be built into a kernel, as a module for example. For that:

- They use nothing from the C library except `memcpy`, `memmove`, `memset` and `memcmp`.
- They allocate no memory. The caller provides it, and every table has a fixed limit.
- They use no floating point, and no function needs more than 1 KB of stack.
- Random numbers and cryptography are callbacks that may answer later.
- One caller at a time. The daemon does that with its main thread, a kernel with a lock or a work queue.

Every build also compiles them this way and fails if they need anything more. The kernel supplies locking, timers, and whatever it offers to programs.

Running as a daemon is the recommended way. This code reads data from any stranger in radio range, and a mistake in a process without root does far less harm than one in a kernel.

The rule does not limit what BlueHen can use. It is there so a test can say "30 seconds passed" without waiting, feed any parser from a fuzzer, and run two complete stacks against each other in one process.

## 5. Runtime

### Event loop

`src/rt/loop.h` offers: watch a descriptor, set a timer, post work from another thread, run. Four backends are supplied:

| Backend | For | Wake-up and timers |
|---|---|---|
| `epoll` | Linux and systems that offer it | `eventfd`; `timerfd` for audio pacing |
| `kqueue` | BSDs, macOS | `EVFILT_USER`, `EVFILT_TIMER` |
| `poll` | any POSIX system | a pipe; the timeout argument |
| `select` | systems without a usable `poll` | the same |

The build picks the best one available, and `-DBLUEHEN_LOOP=poll` overrides it. A port can supply its own by filling in one structure of function pointers. All backends pass the same test file.

### Clock

What we need is the C23 call `timespec_get()` with `TIME_MONOTONIC`. (`timespec_getres()` returns the clock's resolution, not the time. It is useful once at start-up, to check that the clock is fine enough for audio.)

glibc 2.44 has all of these. Smaller C libraries may not.

- `src/rt/clock.c` uses them where `TIME_MONOTONIC` is defined and `clock_gettime(CLOCK_MONOTONIC)` elsewhere. This is the only file that knows the difference. C23 makes `TIME_MONOTONIC` optional, so the fallback has to stay.
- Time inside BlueHen is unsigned 64-bit nanoseconds. Milliseconds are too coarse for audio.

### Threads

C11 `<threads.h>` is used directly. glibc has all of it.

- macOS does not ship `<threads.h>` **[check]**. A small `src/rt/threads_posix.h` maps the functions we use to pthreads there.
- `cnd_timedwait` and `mtx_timedlock` take wall-clock time, so a clock correction would end them early or late. BlueHen does not use them: timed waiting goes through the event loop.
- Thread priority is not in C11. Raising the audio thread's priority is one optional function in `rt`.

| Thread | Work |
|---|---|
| Main | Owns all protocol state and writes to the controller. Never blocks. |
| Audio, one per stream | Encodes or decodes, keeps the pace, exchanges packets with the main thread through a lock-free ring and an `eventfd`. |
| Storage | Writes keys and settings, so a slow disk cannot delay a connection. |

One owner for protocol state means no locks inside the protocol code. Other threads of an embedding program call the public API, which posts to the main thread.

## 6. Transports

A transport delivers whole HCI packets in both directions and reports "up", "down" and "packets were lost". Supplied:

1. **Linux**: the kernel's HCI user channel, which hands a whole controller to one process. Needs `CAP_NET_ADMIN`. **[check]**
2. **H4 stream**: any descriptor carrying a type byte plus a packet. Used for serial controllers, the virtual controller, and third-party test peers.
3. **Handed over** (`fd:N`): a channel another program opened and left as descriptor N, so that the daemon needs no privilege of its own. A socket that keeps packets apart carries one packet a read or write; a stream socket, FIFO or terminal carries H4 (a terminal is used as it was set up). It cannot be opened again: when it closes, or the controller on it will not start, the daemon ends with a failure status, and whoever started it hands over a new one. A datagram socket learns that the other end closed only when it next sends.

A port adds its own by filling in one structure of function pointers, in its own tree if it prefers.

After lost packets the controller is reset: a lost packet may have been the answer to a command.

## 7. Controller core

Starts the controller, queues commands, and counts packet buffers.

- Classic and Low Energy connections share one table, with separate credit pools for classic and Low Energy when the controller has both.
- Fair sending: one busy connection (audio) cannot starve another (a mouse).
- Discovery: classic inquiry with names, and Low Energy scanning, run together and merged into one device list. A dual-mode device appears once.
- Random private addresses are used and resolved for Low Energy.
- A controller without a public address uses the owner's static random address for Low Energy connections and pairing; scanning stays under a temporary one. The controller has one register for both, so the core sets it before each use, and never connects from the temporary address or sends a scan request from the static one.
- Discovery can be paused while a connection is made: it stays on for whoever asked, but runs nothing in the controller.
- Paired Low Energy devices come back by advertising. While nobody is discovering, a passive scan with a low duty cycle waits for them; it sends nothing and notes nothing about other devices.
- Everything is gated on what the controller says it supports.

Limits (connections, channels, queue lengths, reassembly size) are compile-time constants in one header, each overridable with `-D`.

## 8. Protocols and profiles

| Layer | Classic | Low Energy |
|---|---|---|
| Channels | L2CAP basic mode; retransmission mode where a profile needs it | fixed channels; credit-based channels |
| Pairing | Secure Simple Pairing, or a PIN for old devices, run by the controller, decided by us | SMP: Secure Connections, and legacy when policy allows |
| Services | SDP, client and server | ATT/GATT, client and server |
| Keyboards, mice, gamepads | HID | HID over GATT |
| Music | A2DP, AVRCP (volume, buttons, track names) | LE Audio, later |
| Calls and microphone | RFCOMM, HFP | LE Audio, later |
| Files | OBEX push | |

**SBC** is the one codec every A2DP device supports. It is written from the A2DP specification, in fixed point, so it runs on machines without floating-point hardware. AAC and others can be added later behind the same interface.

## 9. Security

Anything received over the air is hostile, and so is the controller.

1. Every parser takes a pointer and a length, and every length is checked against both the buffer and a fixed limit before use.
2. A peer can never decide how much memory is allocated.
3. The machine is visible and accepts pairing only while the user has the Bluetooth window or a pairing request open, with a time limit. Both end when the daemon ends: the transport has to leave the controller reset.
4. Classic links must use a 16-byte encryption key; a shorter one is disconnected. Exceptions are per device, by an administrator.
5. Keys made by pairing one way (classic or Low Energy) never replace a stronger key for the other.
6. A bonded device that suddenly has no key is an error shown to the user, never a silent new pairing.
7. Keyboard input is accepted only from bonded devices over an encrypted link.
8. Keys, passkeys and secrets never reach logs, captures or the control socket.
9. `bluehend` runs as its own user with access to the controller node, `/dev/uinput` and its key directory.

### Cryptography

Classic pairing runs in the controller. Low Energy pairing needs P-256, AES and AES-CMAC from the host. They come from OpenSSL through a small interface (`include/bluehen/crypto.h`: key pair, shared secret, AES block, CMAC, random), so a system can supply something else. No elliptic-curve code of our own.

### Pairing policy is set per system

| | Desktop default | Strict |
|---|---|---|
| User confirms every pairing | yes | pairing window opened by a button or an administrator |
| Old PIN pairing | allowed, can be switched off | refused |
| Low Energy Secure Connections | preferred | required |
| Older Low Energy pairing | allowed, with a warning | per-device exception only |

Devices from before Bluetooth 2.1, including some old keyboards, can only pair with a PIN. It protects poorly against someone listening during pairing, so a device that can do better is never allowed to fall back to it.

A pairing does not move or replace a bond by what the device says of itself: if the identity address it sends is not the address it showed itself as, and that identity is bonded or blocked (or the address it showed is bonded), the pairing fails and the user has to remove the old device first.

### Reconnecting

A Low Energy device that is bonded, trusted and not blocked is connected when it is heard advertising as connectable, once per time it is heard. Classic devices call us. A trusted classic device is also called, after 1, 2, 4 and up to 60 seconds, at most 10 times, when it was lost: the link timed out (reason 0x08), the link layer stopped answering (0x22) or the controller was reset. It is not lost when it ended the link itself (0x13 to 0x15), when we ended it, when authentication or encryption failed, or after the power was switched off. The counts start anew after a secured link has lasted 30 seconds.

After the user disconnects a device nothing reconnects it, and it is refused if it calls, until the user connects or pairs it again or the daemon is started again.

### Key store

One file per bonded device, `DIR/<controller address>/<device address>-public` or `-random`, with `DIR` normally `/var/lib/bluehen`. A file holds both the classic and the Low Energy keys of its device. A controller without a public address has its one random address kept beside them in `own-address`.

- Saving writes a temporary file (mode 0600), syncs it, keeps the old file under a second name, renames the new one over it and syncs the directory. If that last step fails the old file is put back, where the file system has hard links. A crash or a full disk leaves the old record or the new one, and a pairing is reported as done only after the sync. The file system must offer owners and modes.
- Loading distrusts what is there. The directories must be ours and writable by nobody else; a file must be a regular one, ours, closed to others, and exactly what we would have written. One that is not is named in the log, left where it is and ignored; saving that device again replaces it.
- The format is our own text with a version in its first line and `end` as its last, so a cut file is never taken for a whole one.
- Writing is done by the storage thread. Reading happens once, when the controller is known.
- At most `BH_BONDS_MAX` devices, and `BH_STORE_QUEUE` changes waiting.

## 10. Front ends

- **`org.bluez` on D-Bus**: the part of BlueZ's documented interface that desktops and PipeWire use. Written from BlueZ's published interface documentation and from watching what those programs call. It is optional at build time. Uses the D-Bus reference library. Anything not implemented returns the documented error, never a false success.
- **Control socket**: a small local socket for `bluehenctl`, for tests, and for systems without D-Bus. Access is limited by the socket's owner and mode.

Both call the same internal interface and hold no state of their own.

### Audio

PipeWire's Bluetooth plugin expects to receive a Bluetooth socket from BlueZ and may use Linux-only socket options on it. **[check]** Two ways to connect headphones:

- **A.** Give PipeWire's plugin a socket pair, if it accepts one. PipeWire then encodes.
- **B.** BlueHen encodes and appears to PipeWire as an output device through its public client API.

B is the expectation: systems without PipeWire need BlueHen's own encoder anyway, and it does not depend on PipeWire's internals. A short experiment before milestone 4 decides. Other audio systems connect through the same `src/port` interface.

### Input

Keyboards, mice and gamepads go to `/dev/uinput` where it exists. Other systems supply their own file in `src/port`.

## 11. Testing

1. **Unit tests** under address and undefined-behavior sanitizers, including truncation of every packet at every length.
2. **Fuzzing** of every parser, and a check that removing any single length test makes a test fail.
3. **Published examples** from the specification for all pairing mathematics, recomputed with OpenSSL.
4. **Two stacks in one process** joined by `btsim`, with simulated time: connect, pair, stream, lose packets, disconnect.
5. **An independent peer.** Tests 1 to 4 cannot find a misread specification. Google's Bumble, a separate implementation in Python under the Apache 2.0 license, plays the other device. It runs on the development machine only and is never shipped.
6. **Real radios**, through the Linux transport.
7. **Real devices paired by hand** at the end of milestones 2 to 5.

Every packet can be written to a capture file that Wireshark opens, with secrets removed.

## 12. Milestones

Classic and Low Energy advance together in every one. Each gets its own plan and ends with something usable.

| # | Result | Contents |
|---|---|---|
| 1 | **The desktop shows the devices nearby** | Runtime with four loop backends, clock, transports, controller core, discovery, `org.bluez` read side, virtual controller |
| 2 | **Pairing works** | L2CAP, connections, classic and Low Energy pairing, key store, pairing dialogs, SDP and GATT clients, reconnection |
| 3 | **Keyboards, mice, gamepads** | HID and HID over GATT, `uinput` |
| 4 | **Headphones and speakers** | AVDTP, A2DP, SBC, AVRCP, PipeWire |
| 5 | **Phones and headset microphones** | A2DP receiving, RFCOMM, HFP with voice, OBEX file transfer |
| later | | LE Audio, network sharing, more codecs |

Milestone 2 pairs a device and keeps the bond. Using it as a keyboard or headphones comes with 3 and 4.

## 13. Risks

| Risk | Answer |
|---|---|
| A shared misreading of the specification | Independent peer, then real devices, in every milestone from 2 on |
| `org.bluez` is large and programs depend on its details | Grow it by what desktops and PipeWire actually call, each call with a test |
| Devices that break the specification | Captures from real devices become test cases |
| Audio stutter from a busy main thread | It never blocks. Milestone 4 measures its worst delay under load. |
