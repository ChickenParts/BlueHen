// The channel to a controller. A transport is chosen by a spec "prefix:argument"; built
// in are "h4:/path/to/socket", "linux:hci0" and "fd:N" (a channel that was handed over
// open; see src/transport/fd.c). A port adds its own with
// bh_transport_register(). Errors are negative errno values. Everything runs on the
// loop's thread.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct bh_loop;

struct bh_transport_cb {
	void *ctx;
	void (*rx)(void *ctx, const uint8_t *h4, size_t len); // one whole packet, type byte first
	void (*link)(void *ctx, bool up);                     // packets can be sent, or cannot
	void (*blocked)(void *ctx, bool blocked);             // the radio is switched off (rfkill)
	void (*lost)(void *ctx);                              // packets were dropped
	void (*gone)(void *ctx);                              // for good; close it. Called once.
};

struct bh_transport;
struct bh_transport_ops {
	const char *prefix;
	// Sets t->impl. Must not call a callback before it returns. 0 or -errno.
	int (*open)(struct bh_transport *t, struct bh_loop *, const char *arg);
	int (*send)(struct bh_transport *t, const uint8_t *h4, size_t len); // 0 or -errno, never blocks
	void (*close)(struct bh_transport *t);                              // frees t->impl
};

struct bh_transport {
	const struct bh_transport_ops *ops;
	struct bh_transport_cb cb;
	void *impl;
	unsigned held;
	bool closed;
};

// NULL: *err says why. -ENOTRECOVERABLE: opening the spec again cannot work either.
struct bh_transport *bh_transport_open(struct bh_loop *, const char *spec, const struct bh_transport_cb *, int *err);
int bh_transport_send(struct bh_transport *, const uint8_t *h4, size_t len);
void bh_transport_close(struct bh_transport *); // safe from within a callback
void bh_transport_register(const struct bh_transport_ops *);

// For a port: hold around a run of callbacks, so that one of them may close the
// transport. release() returns false when it did, and then t is gone.
void bh_transport_hold(struct bh_transport *t);
bool bh_transport_release(struct bh_transport *t);

// A port (BLUEHEN_EXTRA_SOURCES) defines this and registers its transports in it.
void bh_port_init(void);
