// The Attribute Protocol and the Generic Attribute Profile (Core 6.0 Vol 3 Parts F and
// G) on the LE fixed channel BH_CID_ATT: asking a device which services it offers, its
// name, appearance and PnP ID, and a server with the GAP service (our name and
// appearance, read only) and an empty GATT service. Our list of services never changes,
// so there is no Service Changed characteristic (Part G 7.1). No system calls; one
// caller at a time.
//
// The owner calls bh_att_init() after bh_l2cap_init() and before a link is up, and
// bh_att_tick() at bh_att_next(). Everything else arrives through L2CAP.
//
// One channel per link carries both directions. The server answers on an unencrypted
// link too, with nothing but the above. Everything the other device sends is hostile.
#pragma once
#include "bluehen/link.h"
#include "bluehen/services.h"
#include "proto/l2cap.h"

#define BH_ATT_MTU_DEFAULT 23u // Part G 5.2.1
#define BH_ATT_REQ_MAX 7u      // the longest request we send

// Private. A browse.
struct bh_att_job {
	uint8_t state, step;
	bool starting;
	int err;
	uint16_t next;                      // where the next request starts
	uint16_t info_start, info_end;      // the Device Information service
	uint16_t name_handle, name_len;
	uint64_t deadline;
	bh_services_fn done;
	void *arg;
	uint8_t name[BH_NAME_MAX];
	struct bh_services result;
};
// Private. The channel of one link.
struct bh_att_bearer {
	int ch; // 0: free
	uint16_t handle, mtu;
	uint16_t peer_mtu; // what the other side's Exchange MTU Request said, 0: none yet
	bool dead;    // a transaction timed out: nothing more is sent or taken (3.3.3)
	bool broken;  // the other side answered wrongly: we ask it nothing more
	bool mtu_done, confirm_owed;
	uint8_t job;  // 1 + its index, 0: none
	uint8_t req_len;
	bool req_unsent;
	uint8_t req[BH_ATT_REQ_MAX];
	uint64_t req_deadline;
	uint16_t rsp_len; // of an answer of our server that waits for room
	uint8_t rsp[BH_ATT_MTU];
};

// Provided by the caller; treat the members as private.
struct bh_att {
	struct bh_l2cap *l2cap;
	struct bh_links *links;
	uint64_t now; // of the call or the PDU being handled
	uint16_t appearance;
	uint16_t name_len;
	char name[BH_NAME_MAX + 1];
	bool (*name_readable)(void *ctx, uint16_t handle);
	void *name_ctx;
	struct bh_att_bearer bearer[BH_CONN_MAX];
	struct bh_att_job job[BH_CONN_MAX + 1]; // one more: done() may start the next
};

// Takes the fixed channel BH_CID_ATT. `name` (NULL: "") and `appearance` are what our
// server says of us.
void bh_att_init(struct bh_att *, struct bh_l2cap *, struct bh_links *, const char *name, uint16_t appearance);
// GAP has our name kept from unauthenticated devices while we are not discoverable
// (Vol 3 Part C 12.1): `readable` says whether the other side of this link may read it,
// and is asked each time. No: Insufficient Authentication. NULL, as after init: anyone.
void bh_att_guard_name(struct bh_att *, bool (*readable)(void *ctx, uint16_t handle), void *ctx);
// Our name from now on, cleaned and cut to BH_NAME_MAX bytes.
void bh_att_set_name(struct bh_att *, const char *name);
// Ask the device on this LE link what it offers; done() follows, never from inside this
// call. 0, -BH_E_NOENT (no such LE link), -BH_E_AGAIN (a browse of this link is running)
// or -BH_E_PIPE (this link's ATT channel is no longer usable). Then done() does not
// follow. A request unanswered for 30 s, or a browse longer than BH_GATT_BROWSE_NS,
// also disconnects the link.
int bh_gatt_browse(struct bh_att *, uint16_t handle, bh_services_fn done, void *arg, uint64_t now);
void bh_att_tick(struct bh_att *, uint64_t now);
uint64_t bh_att_next(const struct bh_att *); // absolute ns, UINT64_MAX = nothing
