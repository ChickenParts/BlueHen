// The Service Discovery Protocol (Core 6.0 Vol 3 Part B) on the L2CAP channel PSM 1:
// asking a classic device which services it offers, and a server that answers the same
// about us with two records: the SDP server itself and our Device Identification
// (Device ID Profile 1.3). No system calls; one caller at a time.
//
// The owner calls bh_sdp_init() after bh_l2cap_init(), and bh_sdp_tick() at
// bh_sdp_next(). Everything else arrives through L2CAP.
//
// The server answers whoever can reach it, also on an unencrypted link, with those two
// records and nothing else. Everything the other device sends is hostile.
#pragma once
#include "bluehen/services.h"
#include "proto/l2cap.h"

#define BH_SDP_ANSWER_MAX 192u // no response of our server is longer

// Private.
struct bh_sdp_job {
	struct bh_sdp *sdp;
	uint8_t state, query, parts, cont_len, cont[16];
	bool starting, unsent, primary;
	int ch, err;
	uint16_t handle, tid;
	uint32_t got; // of data
	uint64_t deadline;
	bh_services_fn done;
	void *arg;
	struct bh_services result;
	uint8_t data[BH_SDP_BYTES_MAX];
};
// A channel to our server. Private.
struct bh_sdp_peer {
	int ch;        // 0: free
	uint32_t hash; // of the request it belongs to
	uint16_t offset;
	uint16_t len; // of an answer that waits for room
	uint8_t answer[BH_SDP_ANSWER_MAX];
};

// Provided by the caller; treat the members as private.
struct bh_sdp {
	struct bh_l2cap *l2cap;
	uint16_t tid;
	uint8_t di_len, di[64]; // the attributes of our Device Identification record
	struct bh_sdp_job job[BH_CONN_MAX + 1]; // one more: done() may start the next
	struct bh_sdp_peer peer[BH_SDP_CHANNELS];
};

// Takes PSM 1. `id` is what our Device Identification record says (copied); NULL: no
// such record.
void bh_sdp_init(struct bh_sdp *, struct bh_l2cap *, const struct bh_device_id *id);
// Ask the device on this classic link what it offers; done() follows, never from inside
// this call. Opens its own channel and closes it again.
// 0, -BH_E_NOENT (no such link), -BH_E_INVAL (an LE link), -BH_E_AGAIN (a browse of this
// link is running) or -BH_E_NOBUFS (no channel left). Then done() does not follow.
int bh_sdp_browse(struct bh_sdp *, uint16_t handle, bh_services_fn done, void *arg, uint64_t now);
void bh_sdp_tick(struct bh_sdp *, uint64_t now);
uint64_t bh_sdp_next(const struct bh_sdp *); // absolute ns, UINT64_MAX = nothing
