// Connections, classic and LE, on top of the controller core (hci.h): calling, answering,
// disconnecting and encrypting. Feed it the core's events, command answers, states and
// ACL data; it sends its commands through the core. No system calls; one caller at a
// time. A callback may call back into the same bh_links.
//
// The machine can be neither found nor called until bh_link_connectable() says so.
// A connection nobody asked for is ended without being reported. A classic link counts
// as encrypted only with a 16 byte key, and is ended otherwise.
#pragma once
#include "bluehen/hci.h"

enum bh_link_kind { BH_CLASSIC, BH_LE };

struct bh_link {
	bool used, outgoing, encrypted, aes_ccm;
	enum bh_link_kind kind;
	uint16_t handle;
	uint8_t addr[6]; // least significant byte first
	bool random;     // LE only: the address is a random one
	uint8_t key_size; // classic: 16 once encrypted; LE: 0 until bh_link_le_key_size()
	// The address we made the link with, and its type, as LE pairing needs it: the
	// controller's public address, or, without one, the static random address of
	// bh_link_own_address(). All zeroes: neither.
	uint8_t own_addr[6];
	bool own_random;
};

// A status or reason is an HCI code (>= 0) or BH_R_* (< 0). Callbacks may be NULL; a
// missing accept refuses every call, a missing ltk_wanted answers that there is no key.
struct bh_link_io {
	void *ctx;
	void (*up)(void *ctx, const struct bh_link *);
	// A connection asked for (or accepted) did not come about.
	void (*failed)(void *ctx, enum bh_link_kind, const uint8_t addr[6], int status);
	void (*down)(void *ctx, const struct bh_link *, uint8_t reason);
	bool (*accept)(void *ctx, const uint8_t addr[6], uint32_t cod); // incoming classic
	// Status 0: the link is now encrypted. Anything else: it is not; on a classic link
	// with a short key, or on one that stopped being encrypted, down() follows.
	void (*encrypted)(void *ctx, const struct bh_link *, int status);
	// The other side, as LE central, wants the key: answer with bh_link_ltk_reply().
	void (*ltk_wanted)(void *ctx, const struct bh_link *, const uint8_t rand[8], uint16_t ediv);
	// `first`: the start of an L2CAP frame rather than a continuation.
	void (*acl)(void *ctx, const struct bh_link *, bool first, const uint8_t *, size_t);
};

// Private.
struct bh_link_slot {
	struct bh_link pub;
	uint8_t state, cancel, drop, keysize; // what this slot is, and three commands it may owe
	uint8_t drop_reason, tries;
	bool timed_out, encrypting, ltk_asked, weak, need_sc;
	bool addressing; // the controller is being given our address; then it is called
	uint16_t serial; // tells this use of the slot from the ones before
	uint64_t deadline, not_before;
};

// Provided by the caller; treat the members as private.
struct bh_links {
	struct bh_hci *hci;
	struct bh_link_io io;
	uint64_t now, retry_at, scan_not_before;
	uint16_t serial;
	bool pumping, connectable, scan_busy;
	uint8_t scan_want, scan_now, scan_sent, scan_tries; // Scan_Enable values
	struct bh_link_slot slots[BH_CONN_MAX];
};

void bh_links_init(struct bh_links *, struct bh_hci *, const struct bh_link_io *);
// For a controller without a public address (bh_hci.have_bdaddr false): the static random
// address (Core 6.0 Vol 6 Part B 1.3.2.1) that LE connections are made from, which the
// owner keeps so that bonded devices find us again; NULL: none. A controller with a
// public address uses that, and this one is not used. Call it before
// bh_disc_watch(), which listens under it. 0, -BH_E_INVAL (not a static random address)
// or -BH_E_AGAIN (a connection is being made).
int bh_link_own_address(struct bh_links *, const uint8_t addr[6]);
// Start a connection; up() or failed() follows. One can be made at a time.
// 0, -BH_E_NODEV (not ready), -BH_E_INVAL (the controller has no such radio),
// -BH_E_AGAIN (one is being made, no room for the command, or discovery is scanning under
// another address: pause it), -BH_E_EXIST (already connected) or -BH_E_NOBUFS (no free
// link).
int bh_link_connect(struct bh_links *, enum bh_link_kind, const uint8_t addr[6], bool random, uint64_t now);
// Give up the connection being made, if any: failed() follows. If it came up first,
// up() is followed by down().
void bh_link_cancel(struct bh_links *, uint64_t now);
// down() follows. `reason` is one of those HCI_Disconnect allows (0x13: the user).
// 0, -BH_E_NOENT or -BH_E_INVAL.
int bh_link_disconnect(struct bh_links *, uint16_t handle, uint8_t reason, uint64_t now);
// On an LE link we made: encrypt with this key; encrypted() follows.
// 0, -BH_E_NOENT, -BH_E_INVAL, -BH_E_AGAIN or -BH_E_NODEV.
int bh_link_encrypt_le(struct bh_links *, uint16_t handle, const uint8_t rand[8], uint16_t ediv,
		       const uint8_t ltk[16]);
// On a classic link that has been authenticated: turn encryption on; encrypted()
// follows. 0, -BH_E_NOENT, -BH_E_INVAL (an LE link), -BH_E_EXIST (it is on),
// -BH_E_AGAIN or -BH_E_NODEV.
int bh_link_encrypt(struct bh_links *, uint16_t handle, uint64_t now);
// The key of this classic link is one of Secure Connections: from now on it counts as
// encrypted only with AES-CCM, and is ended otherwise. 0, -BH_E_NOENT, -BH_E_INVAL (an
// LE link) or -BH_E_PIPE (it was encrypted otherwise already: distrusted at once).
int bh_link_require_sc(struct bh_links *, uint16_t handle, uint64_t now);
// The key of this link must not be used: it is not reported encrypted again, data on it
// is dropped, and it is disconnected (authentication failure). down() follows, and no
// other callback.
void bh_link_distrust(struct bh_links *, uint16_t handle, uint64_t now);
// The classic link with this device: one that is up (`used`), or one being made, which
// has no handle yet. NULL: none.
const struct bh_link *bh_link_classic(const struct bh_links *, const uint8_t addr[6]);
// The answer to ltk_wanted(); ltk NULL: there is none.
// 0, -BH_E_NOENT (not asked), -BH_E_AGAIN or -BH_E_NODEV.
int bh_link_ltk_reply(struct bh_links *, uint16_t handle, const uint8_t ltk[16]);
// On an LE link we made: ask the controller for these parameters, in its units (Core 6.0
// Vol 4 Part E 7.8.18), which the caller has checked.
// 0, -BH_E_NOENT, -BH_E_INVAL, -BH_E_AGAIN or -BH_E_NODEV.
int bh_link_update_le(struct bh_links *, uint16_t handle, uint16_t interval_min, uint16_t interval_max,
		      uint16_t latency, uint16_t timeout);
// Answer calls from classic devices (connectable) and inquiries (discoverable). While
// connectable, an LE central that finds us advertising is let in too. Both are off
// again when the controller is switched off or lost. 0 or -BH_E_NODEV.
int bh_link_connectable(struct bh_links *, bool connectable, bool discoverable);
const struct bh_link *bh_link_find(const struct bh_links *, uint16_t handle);
// For whoever supplied the key of an encrypted LE link (the controller is not asked):
// its size, which becomes key_size. Nothing on a classic link or an unencrypted one.
void bh_link_le_key_size(struct bh_links *, uint16_t handle, uint8_t size);

// The core's callbacks, passed on.
void bh_links_event(struct bh_links *, uint8_t code, const uint8_t *p, size_t len, uint64_t now);
void bh_links_cmd_done(struct bh_links *, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len,
		       uint64_t now);
void bh_links_hci_state(struct bh_links *, enum bh_hci_state, uint64_t now);
void bh_links_acl(struct bh_links *, uint16_t handle, uint16_t flags, const uint8_t *data, size_t len,
		  uint64_t now);
void bh_links_tick(struct bh_links *, uint64_t now);
uint64_t bh_links_next(const struct bh_links *); // absolute ns, UINT64_MAX = nothing
