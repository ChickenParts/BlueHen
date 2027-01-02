// What another device offers: the answer to bh_sdp_browse() (classic, sdp.h) and to
// bh_gatt_browse() (LE, att.h). The two lists are kept apart by the caller.
#pragma once
#include "bluehen/limits.h"
#include <stdbool.h>
#include <stdint.h>

// Device identification: the Device ID Profile 1.3 record over SDP, the PnP ID
// characteristic over GATT.
struct bh_device_id {
	uint16_t source; // who gave out `vendor`: 1 the Bluetooth SIG, 2 the USB Implementers Forum
	uint16_t vendor, product;
	uint16_t version; // 0xJJMN: version JJ.M.N
};

struct bh_services {
	uint8_t uuids[BH_DEV_UUIDS][16]; // most significant byte first, each once
	unsigned n_uuids;
	bool cut; // there were more than BH_DEV_UUIDS: the rest are left out
	bool has_id;
	struct bh_device_id id;
	// From GATT only.
	char name[BH_NAME_MAX + 1]; // valid UTF-8 without control characters; "" unknown
	bool has_appearance;
	uint16_t appearance;
};

// The end of a browse, exactly once. `err` is 0, or why it stopped early:
//   -BH_E_NOENT     the other side has no such service to ask
//   -BH_E_PIPE      the channel or the link went away
//   -BH_E_IO        it refused with an error
//   -BH_E_PROTO     it broke the protocol
//   -BH_E_NOBUFS    its answer is larger than we keep
//   -BH_E_TIMEDOUT  it did not answer in time
// The result is never NULL and holds whatever was found; it lasts until the callback
// returns.
typedef void (*bh_services_fn)(void *arg, int err, const struct bh_services *);
