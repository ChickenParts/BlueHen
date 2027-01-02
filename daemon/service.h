// The daemon's service: one controller behind a transport, discovery on it, and who has
// asked for what. Front ends (the control socket, org.bluez) sit on it. Errors are
// negative errno values. Everything runs on the loop's thread.
#pragma once
#include "bluehen/discovery.h"
#include "device.h"
#include <stdbool.h>

struct bh_loop;
struct bh_service;

struct bh_adapter {
	uint8_t addr[6]; // least significant byte first
	char name[BH_NAME_MAX + 1];
	uint32_t cod; // Class_of_Device
	bool powered, blocked, discovering;
	bool discoverable, pairable; // bh_service_visible()
};

// A front end hears of changes. A callback must not call back into the service.
struct bh_service_cb {
	void *ctx;
	void (*adapter)(void *ctx, bool present);
	void (*adapter_changed)(void *ctx);
	void (*device)(void *ctx, const struct bh_device *, enum bh_dev_change);
	// Pairing or encrypting failed and nobody had asked for it: a device that called
	// us, or one we reconnected by ourselves. NULL: nobody wants to know.
	void (*failed)(void *ctx, const struct bh_device *, enum bh_pair_result);
	// A device paired with under a private address has said who it is: from now on it is
	// `is`, under its identity address. device() follows, with `was` removed. NULL: nobody
	// wants to know.
	void (*identified)(void *ctx, const struct bh_device *was, const struct bh_device *is);
};

struct bh_service_stats {
	unsigned devices, resets, timeouts;
};

struct bh_service *bh_service_new(struct bh_loop *, const char *controller, bool trace);
void bh_service_free(struct bh_service *);
// The loop was ended because the controller's channel cannot come back.
bool bh_service_failed(const struct bh_service *);
void bh_service_start(struct bh_service *); // opens the controller, and again every 2 s while it is not there
// Switches scanning off, resets the controller and then quits the loop.
void bh_service_shutdown(struct bh_service *);

int bh_service_listen(struct bh_service *, const struct bh_service_cb *); // 0 or -ENOBUFS
const struct bh_adapter *bh_service_adapter(const struct bh_service *);   // NULL if none
int bh_service_power(struct bh_service *, bool on);                        // -ERFKILL while blocked, -ENODEV
// One vote per client; discovery runs while anyone votes, for the union of the votes.
// -ENODEV, -ENETDOWN (not powered), -EINVAL or -ENOBUFS.
int bh_service_discover(struct bh_service *, const void *client, bool classic, bool le);
int bh_service_undiscover(struct bh_service *, const void *client); // -ENOENT
bool bh_service_voted(const struct bh_service *, const void *client);
void bh_service_client_gone(struct bh_service *, const void *client);
// bh_dev_remove() without a result: a bonded or connected device goes a little later.
int bh_service_forget(struct bh_service *, const struct bh_device *); // -ENOENT
void bh_service_each(struct bh_service *, void (*fn)(void *, const struct bh_device *), void *ctx);
struct bh_service_stats bh_service_stats(struct bh_service *);

void bh_addr_str(char out[18], const uint8_t addr[6]); // "AA:BB:CC:DD:EE:FF"
