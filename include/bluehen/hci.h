// Controller core: start-up by capability, command queue, ACL buffer accounting, power.
// It makes no system calls: packets and the time come in as arguments, packets go out
// through a callback. One caller at a time.
#pragma once
#include "bluehen/error.h"
#include "bluehen/limits.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// A command that got no HCI status ends with one of these (HCI statuses are >= 0).
#define BH_R_TIMEOUT (-1)
#define BH_R_OFF (-2)   // the controller went away or was switched off
#define BH_R_RESET (-3) // dropped by a re-initialization

enum bh_hci_state { BH_HCI_DOWN, BH_HCI_BLOCKED, BH_HCI_INIT, BH_HCI_READY, BH_HCI_FAILED };

// Callbacks other than `send` may be NULL.
struct bh_hci_io {
	void *ctx;
	int (*send)(void *ctx, const uint8_t *h4, size_t len); // whole packet, type byte first
	// `ret` holds the return parameters after the status.
	void (*cmd_done)(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len);
	void (*event)(void *ctx, uint8_t code, const uint8_t *p, size_t len); // events the core does not consume
	void (*state)(void *ctx, enum bh_hci_state);
	// An ACL connection came up (status 0), failed (up false, status != 0) or ended.
	// `event` hears of connection and disconnection events too, after this.
	void (*conn)(void *ctx, uint16_t handle, bool up, uint8_t status);
	void (*acl_rx)(void *ctx, uint16_t handle, uint16_t flags, const uint8_t *data, size_t len);
};

struct bh_hci_stats {
	unsigned init_started, init_done, init_failed, cmds_sent, cmds_done, cmds_timeout, cmds_flushed, cmd_nomatch,
		evts, bad_events, bad_packets, other_h4, acl_sent, acl_rx, acl_bad, nocp_unknown, nocp_excess, conn_up,
		conn_down, lost, send_failed, max_inflight, max_acl_inflight;
};

struct bh_hci_cmd_ent {
	bool sent, internal, stamped;
	uint16_t op;
	uint8_t plen;
	uint32_t cookie;
	uint64_t sent_at;
	uint8_t params[255];
};
struct bh_hci_conn {
	bool used, le;
	uint16_t handle;
	unsigned outstanding; // ACL packets the controller still holds
	unsigned qn;          // fragments waiting, oldest at qhead
	uint16_t qhead, qtail;
};
struct bh_hci_acl_ent {
	uint16_t flags, len, next;
	uint8_t data[BH_ACL_FRAG_MAX];
};
// The controller's buffers. [0] takes BR/EDR data, or everything; [1] takes LE data
// when the controller keeps those apart.
struct bh_hci_pool {
	uint16_t len, pkts;
	unsigned out, last; // packets the controller holds; connection served last
};

// Provided by the caller; treat the members as read-only.
struct bh_hci {
	struct bh_hci_io io;
	enum bh_hci_state state;
	uint64_t now;
	bool link, blocked, flushing;
	struct bh_hci_cmd_ent q[BH_CMD_QUEUE]; // FIFO
	unsigned qn, credits;
	int step;          // initialization step in flight, -1 none
	unsigned tries;    // failed initializations in a row
	uint64_t retry_at; // 0 none
	// learned by initialization
	uint8_t hci_version, lmp_version;
	uint16_t manufacturer;
	uint8_t supported[64], features[8], le_features[8];
	bool le, bredr, have_bdaddr;
	bool ssp, secure_connections; // classic pairing: the controller let us switch them on
	uint8_t bdaddr[6]; // least significant byte first, as HCI carries it
	// The one LE random address register (7.8.4), which discovery and connections share:
	// what the controller last accepted, unless a change is on its way.
	uint8_t random_addr[6];
	bool random_known;
	bool random_scanning; // a scan that holds the register at an address of discovery's
	bool random_held;     // a connection is being made from own_static
	// The owner's static random address (bh_link_own_address), kept across resets.
	uint8_t own_static[6];
	bool have_own_static;
	uint8_t class_of_device[3];
	uint16_t acl_len, acl_pkts, le_acl_len, le_acl_pkts;
	uint8_t accept_size;
	// ACL accounting
	struct bh_hci_pool pool[2];
	struct bh_hci_conn conns[BH_CONN_MAX];
	struct bh_hci_acl_ent aclq[BH_ACL_QUEUE]; // each on a connection's list or the free one
	uint16_t acl_free;
	unsigned acl_n, acl_out;
	char name[248]; // Local_Name as written to the controller
	unsigned name_len;
	struct bh_hci_stats st;
};

void bh_hci_init(struct bh_hci *, const struct bh_hci_io *);
// The name other devices see, cut to 248 bytes between characters. It is written to the
// controller at the next initialization.
void bh_hci_set_name(struct bh_hci *, const char *name, size_t len);
// Whether an H4 packet carries a key or passkey: bytes [*from, *from + *n) of it. For
// whoever prints or stores packets.
bool bh_hci_secret(const uint8_t *h4, size_t len, size_t *from, size_t *n);
// The same, and for the keys and the random values the Security Manager sends as ACL
// data, which only whoever has seen the start of a frame can find in its later pieces.
// One of these, zeroed, per controller traced; every packet passes through it in order.
struct bh_hci_trace {
	struct {
		uint16_t key; // handle, direction, in use
		uint8_t got, cid[2], code;
	} acl[2 * BH_CONN_MAX];
	unsigned next; // the one to give up when all are in use
};
bool bh_trace_secret(struct bh_hci_trace *, bool to_controller, const uint8_t *h4, size_t len, size_t *from,
		     size_t *n);
void bh_hci_link(struct bh_hci *, bool up, uint64_t now);         // the transport came or went
void bh_hci_block(struct bh_hci *, bool blocked, uint64_t now);   // rfkill, or the user turned Bluetooth off
void bh_hci_lost(struct bh_hci *, uint64_t now);                  // packets were dropped: start again
void bh_hci_rx(struct bh_hci *, const uint8_t *h4, size_t len, uint64_t now);
void bh_hci_tick(struct bh_hci *, uint64_t now);
uint64_t bh_hci_next(const struct bh_hci *); // absolute ns for the next tick, UINT64_MAX = nothing
// Queue a command, in BH_HCI_READY only. 0, -BH_E_NODEV, -BH_E_AGAIN (queue full),
// -BH_E_INVAL (len > 255) or -BH_E_PIPE. Call bh_hci_next afterwards: its timeout
// starts at the next tick.
int bh_hci_cmd(struct bh_hci *, uint16_t op, const void *params, size_t len, uint32_t cookie);
bool bh_hci_has(const struct bh_hci *, unsigned octet, unsigned bit); // Supported_Commands
bool bh_hci_idle(const struct bh_hci *);                              // no command queued or in flight

// ACL data, used once there are connections to the protocols above.
// 0, -BH_E_NODEV, -BH_E_INVAL (empty), -BH_E_NOENT, -BH_E_NOBUFS, -BH_E_AGAIN (nothing queued).
int bh_hci_acl_send(struct bh_hci *, uint16_t handle, const void *data, size_t len);
// Whether bh_hci_acl_send() would take `len` bytes for this connection now: what it says
// -BH_E_AGAIN to. Asking is how to learn that there is room again.
bool bh_hci_acl_room(const struct bh_hci *, uint16_t handle, size_t len);
unsigned bh_hci_acl_free(const struct bh_hci *, bool le); // buffers left for that kind of link
unsigned bh_hci_credits(const struct bh_hci *);
bool bh_hci_has_conn(const struct bh_hci *, uint16_t handle);
