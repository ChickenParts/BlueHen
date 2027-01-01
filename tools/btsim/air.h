// The air between btsims. Controllers that have joined one can inquire for, page, scan
// for, connect to, pair with and encrypt to each other. What one does reaches another
// BTSIM_AIR_DELAY_NS later, when that one is ticked: tick every controller, at the
// earliest btsim_next() of them all. One caller at a time for all of them.
#pragma once
#include "btsim.h"

#define BTSIM_AIR_DELAY_NS UINT64_C(1000000)

struct btsim_air {
	struct btsim *dev[BTSIM_AIR_MAX];
	unsigned n;
	bool cut[BTSIM_AIR_MAX][BTSIM_AIR_MAX];
	struct btsim_link link[BTSIM_AIR_LINKS];
	uint64_t now; // the latest time any of them has seen
	uint32_t next_id, keys;
	unsigned acl_seen;
	unsigned drop_every; // not 0: every nth ACL data packet between controllers is lost
};

void btsim_air_init(struct btsim_air *);
// After btsim_init(). A ninth controller, or one already there, is not added.
void btsim_air_join(struct btsim_air *, struct btsim *);
// Out of range of each other: nothing passes. Connections between them end with
// Connection Timeout after their supervision timeout (classic 20 s; LE as asked for).
// Times here are counted from the last one the air was told, by btsim_rx or btsim_tick of
// any of its controllers: tick them before cutting.
void btsim_air_cut(struct btsim_air *, struct btsim *a, struct btsim *b);
// In range again: connections that have not timed out yet go on, and what was sent
// meanwhile arrives now.
void btsim_air_restore(struct btsim_air *, struct btsim *a, struct btsim *b);
