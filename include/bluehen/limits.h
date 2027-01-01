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
#define BH_ACL_QUEUE 32u // queued outgoing ACL fragments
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
#ifndef BH_TX_QUEUE
#define BH_TX_QUEUE 64u // packets a transport holds while its channel is full
#endif
#ifndef BH_CLIENTS_MAX
#define BH_CLIENTS_MAX 32u // programs the daemon tracks at once, per front end
#endif

// Mutation testing: a build may switch a single bounds check off (tests/mutant.h).
#ifndef BH_BOUND_OFF
#define BH_BOUND_OFF(id) 0
#endif
