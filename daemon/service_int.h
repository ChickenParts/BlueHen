// What service.c and device.c share. service.c keeps the controller, its power and the
// votes for discovery; device.c everything about single devices, and the protocols that
// takes.
#pragma once
#include "bluehen/transport.h"
#include "service.h"

#define LISTENERS 4

struct vote {
	const void *client; // NULL: free
	bool classic, le;
};

struct bh_dm; // device.c

struct bh_service {
	struct bh_loop *loop;
	const char *spec;
	struct bh_hci_trace traced;
	bool trace, present, user_off, rfkill, stopping, failed;
	int timer, reopen, last_resort;
	struct bh_transport *transport;
	struct bh_hci hci;
	struct bh_disc disc;
	struct bh_adapter adapter;
	struct bh_service_cb cb[LISTENERS];
	unsigned n_cb;
	struct vote votes[BH_CLIENTS_MAX];
	struct bh_dm *dm;
};

void bh_sv_settle(struct bh_service *);  // what every entry from outside ends in
void bh_sv_changed(struct bh_service *); // tells the front ends if the adapter changed

struct bh_dm *bh_dm_new(struct bh_service *); // NULL: no memory
void bh_dm_free(struct bh_dm *);              // after bh_service_end()
void bh_dm_start(struct bh_dm *);             // before the controller is opened
// The controller core's callbacks, and discovery's. bh_dm_state() comes after discovery
// has heard of the state.
void bh_dm_cmd_done(struct bh_dm *, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len);
void bh_dm_event(struct bh_dm *, uint8_t code, const uint8_t *p, size_t len);
void bh_dm_acl(struct bh_dm *, uint16_t handle, uint16_t flags, const uint8_t *data, size_t len);
void bh_dm_state(struct bh_dm *, enum bh_hci_state);
void bh_dm_heard(struct bh_dm *, const uint8_t addr[6], bool random, bool connectable);
bool bh_dm_identity(struct bh_dm *, uint8_t addr[6], bool *random);
// Everything under way ends with `err`, except what waits only for the key store.
void bh_dm_down(struct bh_dm *, int err);
void bh_dm_tick(struct bh_dm *);
void bh_dm_pump(struct bh_dm *); // does what the state now asks for
uint64_t bh_dm_next(const struct bh_dm *);
bool bh_dm_idle(const struct bh_dm *); // nothing left that the daemon's end waits for
void bh_dm_visible_flags(const struct bh_dm *, bool *discoverable, bool *pairable);
