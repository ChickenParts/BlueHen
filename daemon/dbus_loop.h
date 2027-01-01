// A libdbus connection on the event loop, kept up: when the bus goes away, or the name
// is taken, it tries again every 2 s.
#pragma once
#include <dbus/dbus.h>

struct bh_loop;
struct bh_dbus;

struct bh_dbus_cb {
	void *ctx;
	void (*up)(void *ctx, DBusConnection *); // connected and the name is ours
	void (*down)(void *ctx);                 // the connection is going; forget its peers
};

// address NULL: the system bus.
struct bh_dbus *bh_dbus_new(struct bh_loop *, const char *address, const char *name, const struct bh_dbus_cb *);
void bh_dbus_free(struct bh_dbus *);
