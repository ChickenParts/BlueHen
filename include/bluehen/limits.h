// Compile-time limits, each overridable with -D.
#pragma once

#ifndef BH_CMD_QUEUE
#define BH_CMD_QUEUE 16u // queued and in-flight HCI commands
#endif
#ifndef BH_MAX_CREDITS
#define BH_MAX_CREDITS 8u // a controller offering more command credits is clamped
#endif
#ifndef BH_CONN_MAX
#define BH_CONN_MAX 8u
#endif
#ifndef BH_ACL_QUEUE
#define BH_ACL_QUEUE 64u // queued outgoing ACL fragments
#endif
#ifndef BH_ACL_PER_HANDLE
#define BH_ACL_PER_HANDLE 48u // of those, at most this many for one connection
#endif
#ifndef BH_ACL_FRAG_MAX
#define BH_ACL_FRAG_MAX 512u // largest ACL fragment sent
#endif
#ifndef BH_CMD_TIMEOUT_NS
#define BH_CMD_TIMEOUT_NS UINT64_C(2000000000) // unanswered this long: the controller is hung
#endif
#ifndef BH_RETRY_NS
#define BH_RETRY_NS UINT64_C(1000000000) // pause before initializing again
#endif
#ifndef BH_INIT_TRIES
#define BH_INIT_TRIES 3u // failed initializations in a row before giving up
#endif
#ifndef BH_NAME_MAX
#define BH_NAME_MAX 248 // bytes of a device name
#endif
#ifndef BH_DEV_UUIDS
#define BH_DEV_UUIDS 32u
#endif
#ifndef BH_MFG_MAX
#define BH_MFG_MAX 64u
#endif
#ifndef BH_DEVICES_MAX
#define BH_DEVICES_MAX 128u
#endif
#ifndef BH_DEVICE_TTL_NS
#define BH_DEVICE_TTL_NS UINT64_C(180000000000) // unseen this long while discovering: removed
#endif
#ifndef BH_RSSI_STEP
#define BH_RSSI_STEP 8 // a signal change below this many dB alone is not reported
#endif
#ifndef BH_LE_TURN_NS
#define BH_LE_TURN_NS UINT64_C(10240000000) // LE scan time when it cannot run during an inquiry
#endif
// The passive scan that waits for devices to come back (discovery.h), in 0.625 ms units:
// 11.25 ms of every 1.28 s, the values GAP recommends for scanning in the background
// (TGAP(scan_slow_window1) and TGAP(scan_slow_interval1), Core 6.0 Vol 3 Part C Table
// A.1). The controller filters duplicates, so the scan is started afresh now and then to
// hear again from a device that is still there.
#ifndef BH_LE_WATCH_INTERVAL
#define BH_LE_WATCH_INTERVAL 2048u
#endif
#ifndef BH_LE_WATCH_WINDOW
#define BH_LE_WATCH_WINDOW 18u
#endif
#ifndef BH_LE_WATCH_RENEW_NS
#define BH_LE_WATCH_RENEW_NS UINT64_C(10240000000)
#endif
#ifndef BH_TX_QUEUE
#define BH_TX_QUEUE 64u // packets a transport holds while its channel is full
#endif
#ifndef BH_CLIENTS_MAX
#define BH_CLIENTS_MAX 32u // programs the daemon tracks at once, per front end
#endif

#ifndef BH_CONNECT_TIMEOUT_NS
#define BH_CONNECT_TIMEOUT_NS UINT64_C(20000000000) // a connection not made by then is given up
#endif
#ifndef BH_CANCEL_TIMEOUT_NS
#define BH_CANCEL_TIMEOUT_NS UINT64_C(2000000000) // no completion after a cancel: reset
#endif
#ifndef BH_DISCONNECT_TIMEOUT_NS
#define BH_DISCONNECT_TIMEOUT_NS UINT64_C(40000000000) // longer than any supervision timeout: reset
#endif
#ifndef BH_LINK_TRIES
#define BH_LINK_TRIES 3u // refusals of a disconnect, or of becoming invisible, before a reset
#endif
// LE connections (Core 6.0 Vol 4 Part E 7.8.12): 60 ms scan interval and window in
// 0.625 ms units, 30 to 50 ms connection interval in 1.25 ms units, 5 s supervision
// timeout in 10 ms units.
#ifndef BH_LE_CONNECT_SCAN_INTERVAL
#define BH_LE_CONNECT_SCAN_INTERVAL 96u
#endif
#ifndef BH_LE_CONNECT_SCAN_WINDOW
#define BH_LE_CONNECT_SCAN_WINDOW 96u
#endif
#ifndef BH_LE_INTERVAL_MIN
#define BH_LE_INTERVAL_MIN 24u
#endif
#ifndef BH_LE_INTERVAL_MAX
#define BH_LE_INTERVAL_MAX 40u
#endif
#ifndef BH_LE_LATENCY
#define BH_LE_LATENCY 0u
#endif
#ifndef BH_LE_SUPERVISION
#define BH_LE_SUPERVISION 500u
#endif

#ifndef BH_L2CAP_MTU
#define BH_L2CAP_MTU 1024u // largest SDU received or sent
#endif
#ifndef BH_CHANNELS_MAX
#define BH_CHANNELS_MAX 32u // dynamic L2CAP channels, all links together
#endif
#ifndef BH_CHANNELS_PER_LINK
#define BH_CHANNELS_PER_LINK 8u // of those, at most this many for one link
#endif
#ifndef BH_CHANNELS_RESERVED
#define BH_CHANNELS_RESERVED 2u // and this many that no other link can take from it
#endif
#ifndef BH_L2CAP_SERVERS
#define BH_L2CAP_SERVERS 8u // PSMs served
#endif
#ifndef BH_L2CAP_SIG_QUEUE
#define BH_L2CAP_SIG_QUEUE 16u // signaling commands a link holds while it cannot send
#endif
#ifndef BH_L2CAP_RTX_NS
#define BH_L2CAP_RTX_NS UINT64_C(30000000000) // no answer: 1 to 60 s, Core 6.0 Vol 3 Part A 6.2.1
#endif
#ifndef BH_L2CAP_ERTX_NS
#define BH_L2CAP_ERTX_NS UINT64_C(60000000000) // after "pending": 60 to 300 s, 6.2.2
#endif
#ifndef BH_L2CAP_ERTX_MAX_NS
#define BH_L2CAP_ERTX_MAX_NS UINT64_C(300000000000) // however often "pending" comes, 6.2.2
#endif
#ifndef BH_L2CAP_SETUP_NS
#define BH_L2CAP_SETUP_NS UINT64_C(120000000000) // configuration ends by then, 7.1.4
#endif

// Pairing: a person or a device that has not answered by then is given up (no longer than
// the controller waits, Core 6.0 Vol 2 Part C 2.4.1).
#ifndef BH_PAIR_TIMEOUT_NS
#define BH_PAIR_TIMEOUT_NS UINT64_C(30000000000)
#endif
#ifndef BH_PAIR_ENCRYPT_NS
#define BH_PAIR_ENCRYPT_NS UINT64_C(1000000000) // we did not start it and they do not encrypt: we do
#endif
#ifndef BH_PAIR_DRAIN_NS
#define BH_PAIR_DRAIN_NS UINT64_C(5000000000) // after our refusal the controller ends it by then
#endif
// LE pairing (smp.h): how many peers are remembered to have failed, and how long the
// longest of the doubling waits is (Core 6.0 Vol 3 Part H 2.3.6).
#ifndef BH_SMP_ATTEMPTS
#define BH_SMP_ATTEMPTS 16u
#endif
#ifndef BH_SMP_WAIT_MAX_NS
#define BH_SMP_WAIT_MAX_NS UINT64_C(64000000000)
#endif
#ifndef BH_SMP_TIMEOUT_NS
#define BH_SMP_TIMEOUT_NS UINT64_C(30000000000) // 3.4; the specification's value
#endif

// SDP (sdp.h). A browse: how long it may take in all, in how many parts one answer may
// come and how large it may be, and how deep data elements may nest.
#ifndef BH_SDP_TIMEOUT_NS
#define BH_SDP_TIMEOUT_NS UINT64_C(30000000000)
#endif
#ifndef BH_SDP_PARTS
#define BH_SDP_PARTS 64u
#endif
#ifndef BH_SDP_BYTES_MAX
#define BH_SDP_BYTES_MAX 4096u
#endif
#ifndef BH_SDP_DEPTH
#define BH_SDP_DEPTH 8u
#endif
#ifndef BH_SDP_CHANNELS
#define BH_SDP_CHANNELS 16u // channels to our SDP server at once, all links together
#endif

// ATT and GATT (att.h). The largest ATT PDU we take; a request unanswered for this long
// ends the bearer (Core 6.0 Vol 3 Part F 3.3.3), and so does a browse that takes longer
// than this in all.
#ifndef BH_ATT_MTU
#define BH_ATT_MTU 517u // a 512 byte value and its header
#endif
#ifndef BH_ATT_TIMEOUT_NS
#define BH_ATT_TIMEOUT_NS UINT64_C(30000000000) // the specification's value
#endif
#ifndef BH_GATT_BROWSE_NS
#define BH_GATT_BROWSE_NS UINT64_C(60000000000)
#endif

// The key store: bonded devices kept for one controller (no more than BH_DEVICES_MAX, and
// below it so that discovery has room), changes that may wait for the disk, and the
// largest device file.
#ifndef BH_BONDS_MAX
#define BH_BONDS_MAX 64u
#endif
#ifndef BH_STORE_QUEUE
#define BH_STORE_QUEUE 16u
#endif
#ifndef BH_STORE_FILE_MAX
#define BH_STORE_FILE_MAX (1024u + 2u * BH_NAME_MAX + 33u * BH_DEV_UUIDS)
#endif

// The device manager (daemon/device.h). How long the machine is visible or pairable at
// most; requests waiting at once; links from devices without a bond at once, and how long
// one has to pair.
#ifndef BH_VISIBLE_NS
#define BH_VISIBLE_NS UINT64_C(180000000000)
#endif
#ifndef BH_DEV_OPS
#define BH_DEV_OPS 16u
#endif
#ifndef BH_STRANGERS_MAX
#define BH_STRANGERS_MAX 2u
#endif
#ifndef BH_STRANGER_NS
#define BH_STRANGER_NS UINT64_C(60000000000)
#endif
// How long a bonded device that calls while we are pairable has to begin a pairing
// before we encrypt with the key we have.
#ifndef BH_SECURE_GRACE_NS
#define BH_SECURE_GRACE_NS UINT64_C(2000000000)
#endif
// Reconnecting. After an attempt or a link that did not last BH_LINK_STABLE_NS the wait
// is 1, 2, 4 ... seconds, BH_RECONNECT_MAX_NS at most; a lost classic device is called
// this many times.
#ifndef BH_RECONNECT_MAX_NS
#define BH_RECONNECT_MAX_NS UINT64_C(60000000000)
#endif
#ifndef BH_RECONNECT_TRIES
#define BH_RECONNECT_TRIES 10u
#endif
#ifndef BH_LINK_STABLE_NS
#define BH_LINK_STABLE_NS UINT64_C(30000000000)
#endif
// How long an advertisement counts as "it is there", and how long a request waits to
// hear a device with a private address.
#ifndef BH_HEARD_NS
#define BH_HEARD_NS UINT64_C(5000000000)
#endif
#ifndef BH_HEAR_WAIT_NS
#define BH_HEAR_WAIT_NS UINT64_C(20000000000)
#endif
// Private addresses: answers kept, and lookups that may be under way at once.
#ifndef BH_RPA_CACHE
#define BH_RPA_CACHE 128u
#endif
#ifndef BH_RPA_LOOKUPS
#define BH_RPA_LOOKUPS 4u
#endif

// Mutation testing: a build may switch a single bounds check off (tests/mutant.h).
#ifndef BH_BOUND_OFF
#define BH_BOUND_OFF(id) 0
#endif
