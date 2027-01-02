// L2CAP, basic mode and fixed channels (Core 6.0 Vol 3 Part A), on top of the controller
// core (bluehen/hci.h) and the connections (bluehen/link.h): dynamic channels on classic
// links, fixed channels on LE links, and both signaling channels. No system calls; one
// caller at a time.
//
// The owner passes on the links' up(), down() and acl(), and calls bh_l2cap_tick() at
// bh_l2cap_next(). That time may be "at once": ask again after feeding the controller
// core anything, because a finished packet is what makes room to send. Timers start at
// the first tick after what started them.
//
// No callback is made from inside bh_l2cap_send(), _connect() or _close(), unless the
// transport fails under them and takes the links down. A callback may call any function
// here.
#pragma once
#include "bluehen/link.h"

#define BH_CID_ATT 0x0004
#define BH_CID_SMP 0x0006
#define BH_PSM_SDP 0x0001

// Why a channel closed.
enum bh_l2cap_reason {
	BH_L2CAP_LOCAL = 1,         // bh_l2cap_close()
	BH_L2CAP_PEER,              // the other side closed it
	BH_L2CAP_LINK,              // the link is gone
	BH_L2CAP_TIMEOUT,           // no answer in time
	BH_L2CAP_REFUSED_PSM,       // the other side has no such service
	BH_L2CAP_REFUSED_SECURITY,  // it wants a better protected link
	BH_L2CAP_REFUSED_RESOURCES, // it has no room
	BH_L2CAP_REFUSED,           // any other refusal
	BH_L2CAP_CONFIG,            // the two sides could not agree
	BH_L2CAP_PROTOCOL,          // the other side broke the protocol
};

// Callbacks may be NULL. `ch` names one channel until its closed(), and never another.
struct bh_chan_ops {
	// The channel can be used. `mtu_out` is the most bh_l2cap_send() takes; ATT and SMP
	// have smaller limits of their own.
	void (*open)(void *arg, int ch, uint16_t mtu_out);
	// One SDU, until the callback returns or the link goes down from inside it.
	void (*rx)(void *arg, int ch, const uint8_t *, size_t);
	// Exactly once for every channel bh_l2cap_connect() returned or open() named.
	void (*closed)(void *arg, int ch, int reason);
	// After bh_l2cap_send() returned -BH_E_AGAIN: it is worth trying again.
	void (*writable)(void *arg, int ch);
};

struct bh_l2cap_stats {
	unsigned dropped_frames; // incomplete, oversized or out of sequence
	unsigned bad_signals;    // malformed or impossible signaling
	unsigned unknown_cid;    // data for a channel that does not exist
	unsigned sig_full;       // a request ignored: its answer could not be kept
};

// Private.
#define BH_L2CAP_SIG_MAX 48u // one signaling command: the least every device accepts
struct bh_l2cap_sig {
	uint8_t len;
	uint8_t data[BH_L2CAP_SIG_MAX];
};
struct bh_l2cap_link {
	uint8_t state, rx_state, next_ident;
	bool le, central;
	uint16_t handle, serial, got, skip_head;
	uint8_t sq_head, sq_n;
	struct bh_l2cap_sig sq[BH_L2CAP_SIG_QUEUE];
	uint8_t rx[4 + BH_L2CAP_MTU];
};
struct bh_l2cap_chan {
	uint8_t state, link, ident, peer_ident, reason, refused;
	bool told, incoming, closing, owe, ours_ok, theirs_ok, reconfig, cfg_bad, more, want_write;
	uint16_t scid, dcid, psm, mtu_out, peer_mtu, cfg_mtu, blocked_len;
	uint32_t gen;
	uint64_t rtx, limit;
	const struct bh_chan_ops *ops;
	void *arg;
};
struct bh_l2cap_server {
	uint16_t psm; // a fixed channel: its CID
	bool used, fixed, need_encryption;
	const struct bh_chan_ops *ops;
	void *arg;
};
#define BH_L2CAP_FIXED 2u // ATT and SMP

// Provided by the caller; treat the members as private, except st.
struct bh_l2cap {
	struct bh_hci *hci;
	struct bh_links *links;
	uint64_t now;
	uint16_t serial, last_cid;
	uint32_t gen;
	unsigned turn; // which channel is told first that it can send
	bool flushing;
	struct bh_l2cap_stats st;
	void (*unencrypted)(void *ctx, uint16_t handle);
	void *unencrypted_ctx;
	struct bh_l2cap_server servers[BH_L2CAP_SERVERS + BH_L2CAP_FIXED];
	struct bh_l2cap_link link[BH_CONN_MAX];
	// dynamic channels, then each link's fixed ones
	struct bh_l2cap_chan chan[BH_CHANNELS_MAX + BH_CONN_MAX * BH_L2CAP_FIXED];
	uint8_t tx[4 + BH_L2CAP_MTU];
};

void bh_l2cap_init(struct bh_l2cap *, struct bh_hci *, struct bh_links *);
// An LE fixed channel, BH_CID_ATT or BH_CID_SMP: open() for every LE link that comes up.
// 0, -BH_E_INVAL or -BH_E_EXIST.
int bh_l2cap_fixed(struct bh_l2cap *, uint16_t cid, const struct bh_chan_ops *, void *arg);
// Serve a classic PSM. Whatever `need_encryption` says, only SDP's is reachable on an
// unencrypted link. 0, -BH_E_INVAL (not a PSM), -BH_E_EXIST or -BH_E_NOBUFS.
int bh_l2cap_listen(struct bh_l2cap *, uint16_t psm, bool need_encryption, const struct bh_chan_ops *, void *arg);
// `told` hears of every request for a service other than SDP on a classic link that is
// not encrypted (refused as it is): GAP has such a link ended (Vol 3 Part C 5.2.2.2),
// which is the owner's to do. NULL, as after init: nobody.
void bh_l2cap_on_unencrypted(struct bh_l2cap *, void (*told)(void *ctx, uint16_t handle), void *ctx);
// Open a channel on a classic link: the channel (> 0), -BH_E_NOENT (no such link),
// -BH_E_INVAL (an LE link, not a PSM, or not SDP on an unencrypted link) or
// -BH_E_NOBUFS (no channel left for this link).
int bh_l2cap_connect(struct bh_l2cap *, uint16_t handle, uint16_t psm, const struct bh_chan_ops *, void *arg);
// One SDU. 0; -BH_E_AGAIN (no room now: nothing was sent, writable() follows);
// -BH_E_INVAL (longer than the other side takes); -BH_E_PIPE (not open, or closing) or
// -BH_E_NOENT (no such channel).
int bh_l2cap_send(struct bh_l2cap *, int ch, const void *, size_t);
// closed() follows, and nothing else. Fixed channels cannot be closed.
void bh_l2cap_close(struct bh_l2cap *, int ch);
int bh_l2cap_handle(const struct bh_l2cap *, int ch); // the link it is on, or -BH_E_NOENT
uint16_t bh_l2cap_mtu(const struct bh_l2cap *, int ch); // mtu_out now; 0: no such channel

void bh_l2cap_link_up(struct bh_l2cap *, const struct bh_link *, uint64_t now);
void bh_l2cap_link_down(struct bh_l2cap *, uint16_t handle, uint64_t now);
void bh_l2cap_acl(struct bh_l2cap *, uint16_t handle, bool first, const uint8_t *, size_t, uint64_t now);
void bh_l2cap_tick(struct bh_l2cap *, uint64_t now);
uint64_t bh_l2cap_next(const struct bh_l2cap *); // absolute ns, UINT64_MAX = nothing
