// See dbus_loop.h. libdbus asks for descriptors and timeouts to be watched; several
// watches may share a descriptor. Connecting blocks briefly.
#include "dbus_loop.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>

#define RETRY_NS (2 * BH_SEC)
#define WATCHES 16
#define TIMEOUTS 16

struct timeout {
	struct bh_dbus *d;
	DBusTimeout *t;
	int timer;
};

struct bh_dbus {
	struct bh_loop *loop;
	const char *address, *name;
	struct bh_dbus_cb cb;
	DBusConnection *conn;
	bool up, complained;
	int retry, dispatch_timer;
	DBusWatch *watches[WATCHES];
	struct timeout timeouts[TIMEOUTS];
};

static void connect_bus(void *arg);
static void fd_ready(void *arg, unsigned events);

// Watches the union of what the enabled watches of one descriptor ask for.
static void watch_fd(struct bh_dbus *d, int fd)
{
	unsigned want = 0;
	for (unsigned i = 0; i < WATCHES; i++) {
		DBusWatch *w = d->watches[i];
		if (!w || dbus_watch_get_unix_fd(w) != fd || !dbus_watch_get_enabled(w))
			continue;
		unsigned f = dbus_watch_get_flags(w);
		want |= (f & DBUS_WATCH_READABLE ? BH_IN : 0) | (f & DBUS_WATCH_WRITABLE ? BH_OUT : 0);
	}
	bh_loop_fd(d->loop, fd, want, fd_ready, d);
}

static dbus_bool_t add_watch(DBusWatch *w, void *data)
{
	struct bh_dbus *d = data;
	for (unsigned i = 0; i < WATCHES; i++) {
		if (!d->watches[i]) {
			d->watches[i] = w;
			watch_fd(d, dbus_watch_get_unix_fd(w));
			return TRUE;
		}
	}
	return FALSE;
}

static void remove_watch(DBusWatch *w, void *data)
{
	struct bh_dbus *d = data;
	for (unsigned i = 0; i < WATCHES; i++) {
		if (d->watches[i] == w) {
			d->watches[i] = NULL;
			watch_fd(d, dbus_watch_get_unix_fd(w));
		}
	}
}

static void toggle_watch(DBusWatch *w, void *data) { watch_fd(data, dbus_watch_get_unix_fd(w)); }

static void teardown(struct bh_dbus *d)
{
	if (!d->conn)
		return;
	if (d->up)
		d->cb.down(d->cb.ctx);
	d->up = false;
	dbus_connection_close(d->conn); // removes the watches and timeouts
	dbus_connection_unref(d->conn);
	d->conn = NULL;
}

static void retry_later(struct bh_dbus *d)
{
	if (!d->retry)
		d->retry = bh_loop_timer(d->loop, bh_now_ns() + RETRY_NS, connect_bus, d);
}

static void dispatch(struct bh_dbus *d)
{
	while (d->conn && dbus_connection_dispatch(d->conn) == DBUS_DISPATCH_DATA_REMAINS)
		;
	if (d->conn && !dbus_connection_get_is_connected(d->conn)) {
		fprintf(stderr, "bluehend: D-Bus went away\n");
		teardown(d);
		retry_later(d);
	}
}

static void fd_ready(void *arg, unsigned events)
{
	struct bh_dbus *d = arg;
	// Handling one watch may remove others, so look each up again.
	for (unsigned i = 0; i < WATCHES; i++) {
		DBusWatch *w = d->watches[i];
		if (!w || !dbus_watch_get_enabled(w))
			continue;
		unsigned f = dbus_watch_get_flags(w), got = 0;
		if ((events & BH_IN) && (f & DBUS_WATCH_READABLE))
			got |= DBUS_WATCH_READABLE;
		if ((events & BH_OUT) && (f & DBUS_WATCH_WRITABLE))
			got |= DBUS_WATCH_WRITABLE;
		if (events & BH_HUP)
			got |= DBUS_WATCH_HANGUP;
		if (got)
			dbus_watch_handle(w, got);
	}
	dispatch(d);
}

static void timeout_fired(void *arg);

static void arm(struct timeout *t)
{
	if (t->timer > 0)
		bh_loop_cancel(t->d->loop, t->timer);
	t->timer = 0;
	if (dbus_timeout_get_enabled(t->t))
		t->timer = bh_loop_timer(t->d->loop, bh_now_ns() + (uint64_t)dbus_timeout_get_interval(t->t) * BH_MS,
					 timeout_fired, t);
}

static void timeout_fired(void *arg)
{
	struct timeout *t = arg;
	struct bh_dbus *d = t->d;
	DBusTimeout *which = t->t;
	t->timer = 0;
	dbus_timeout_handle(which);
	if (t->t == which)
		arm(t);
	dispatch(d);
}

static dbus_bool_t add_timeout(DBusTimeout *to, void *data)
{
	struct bh_dbus *d = data;
	for (unsigned i = 0; i < TIMEOUTS; i++) {
		struct timeout *t = &d->timeouts[i];
		if (!t->t) {
			*t = (struct timeout){ d, to, 0 };
			arm(t);
			return TRUE;
		}
	}
	return FALSE;
}

static struct timeout *find_timeout(struct bh_dbus *d, DBusTimeout *to)
{
	for (unsigned i = 0; i < TIMEOUTS; i++)
		if (d->timeouts[i].t == to)
			return &d->timeouts[i];
	return NULL;
}

static void remove_timeout(DBusTimeout *to, void *data)
{
	struct timeout *t = find_timeout(data, to);
	if (!t)
		return;
	if (t->timer > 0)
		bh_loop_cancel(t->d->loop, t->timer);
	*t = (struct timeout){ 0 };
}

static void toggle_timeout(DBusTimeout *to, void *data)
{
	struct timeout *t = find_timeout(data, to);
	if (t)
		arm(t);
}

// Messages read during a blocking call wait for a dispatch.
static void dispatch_soon(void *arg)
{
	struct bh_dbus *d = arg;
	d->dispatch_timer = 0;
	dispatch(d);
}

static DBusConnection *open_bus(const char *address, DBusError *err)
{
	if (!address)
		return dbus_bus_get_private(DBUS_BUS_SYSTEM, err);
	DBusConnection *c = dbus_connection_open_private(address, err);
	if (c && !dbus_bus_register(c, err)) {
		dbus_connection_close(c);
		dbus_connection_unref(c);
		c = NULL;
	}
	return c;
}

static void connect_bus(void *arg)
{
	struct bh_dbus *d = arg;
	d->retry = 0;
	DBusError err = DBUS_ERROR_INIT;
	d->conn = open_bus(d->address, &err);
	bool ok = d->conn != NULL;
	if (ok) {
		dbus_connection_set_exit_on_disconnect(d->conn, FALSE);
		ok = dbus_bus_request_name(d->conn, d->name, DBUS_NAME_FLAG_DO_NOT_QUEUE, &err) ==
		     DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER;
		ok = ok && dbus_connection_set_watch_functions(d->conn, add_watch, remove_watch, toggle_watch, d, NULL) &&
		     dbus_connection_set_timeout_functions(d->conn, add_timeout, remove_timeout, toggle_timeout, d, NULL);
	}
	if (!ok) {
		if (!d->complained)
			fprintf(stderr, "bluehend: D-Bus: %s\n",
				dbus_error_is_set(&err) ? err.message : "cannot have the name, it is taken");
		d->complained = true;
		dbus_error_free(&err);
		teardown(d);
		retry_later(d);
		return;
	}
	dbus_error_free(&err);
	d->complained = false;
	d->up = true;
	d->cb.up(d->cb.ctx, d->conn);
	if (!d->dispatch_timer)
		d->dispatch_timer = bh_loop_timer(d->loop, bh_now_ns(), dispatch_soon, d);
}

struct bh_dbus *bh_dbus_new(struct bh_loop *loop, const char *address, const char *name, const struct bh_dbus_cb *cb)
{
	struct bh_dbus *d = calloc(1, sizeof *d);
	if (!d)
		return NULL;
	d->loop = loop;
	d->address = address;
	d->name = name;
	d->cb = *cb;
	connect_bus(d);
	return d;
}

void bh_dbus_free(struct bh_dbus *d)
{
	if (!d)
		return;
	if (d->retry > 0)
		bh_loop_cancel(d->loop, d->retry);
	if (d->dispatch_timer > 0)
		bh_loop_cancel(d->loop, d->dispatch_timer);
	if (d->conn)
		dbus_connection_flush(d->conn);
	teardown(d);
	free(d);
	dbus_shutdown(); // frees what libdbus keeps, for the leak checker
}
