// The service: see service.h. Every entry from outside ends in settle(), which sets the
// timer for whatever the protocol code waits for next.
#include "service.h"
#include "bluehen/transport.h"
#include "core/adv.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#define REOPEN_NS (2 * BH_SEC)
#define SHUTDOWN_NS (1 * BH_SEC)
#define LISTENERS 4

struct vote {
	const void *client; // NULL: free
	bool classic, le;
};

struct bh_service {
	struct bh_loop *loop;
	const char *spec;
	struct bh_hci_trace traced;
	bool trace, present, user_off, rfkill, stopping, failed;
	int timer, reopen;
	struct bh_transport *transport;
	struct bh_hci hci;
	struct bh_disc disc;
	struct bh_adapter adapter;
	struct bh_service_cb cb[LISTENERS];
	unsigned n_cb;
	struct vote votes[BH_CLIENTS_MAX];
};

void bh_addr_str(char out[18], const uint8_t a[6])
{
	snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X", a[5], a[4], a[3], a[2], a[1], a[0]);
}

// ---- telling the front ends ----
static void refresh(struct bh_service *s)
{
	struct bh_adapter *a = &s->adapter;
	a->blocked = s->rfkill;
	a->powered = s->hci.state == BH_HCI_READY && !s->user_off && !s->rfkill;
	a->discovering = bh_disc_active(&s->disc);
	const uint8_t *c = s->hci.class_of_device;
	a->cod = (uint32_t)c[0] | (uint32_t)c[1] << 8 | (uint32_t)c[2] << 16;
	memcpy(a->addr, s->hci.have_bdaddr ? s->hci.bdaddr : a->addr, 6);
}

static void changed(struct bh_service *s)
{
	struct bh_adapter was = s->adapter;
	refresh(s);
	if (!s->present || !memcmp(&was, &s->adapter, sizeof was))
		return;
	for (unsigned i = 0; i < s->n_cb; i++)
		if (s->cb[i].adapter_changed)
			s->cb[i].adapter_changed(s->cb[i].ctx);
}

static void set_present(struct bh_service *s, bool present)
{
	if (s->present == present)
		return;
	s->present = present;
	refresh(s);
	fprintf(stderr, "bluehend: controller %s\n", present ? "ready" : "gone");
	for (unsigned i = 0; i < s->n_cb; i++)
		if (s->cb[i].adapter)
			s->cb[i].adapter(s->cb[i].ctx, present);
}

// ---- time ----
static void on_timer(void *arg);
static void lose_controller(struct bh_service *s);

// A controller that was replugged while Bluetooth is switched off is initialized first:
// only then is there an adapter that can be switched on again.
static void apply_block(struct bh_service *s)
{
	if (!s->stopping)
		bh_hci_block(&s->hci, s->rfkill || (s->user_off && s->present), bh_now_ns());
}

static void settle(struct bh_service *s)
{
	apply_block(s);
	if (s->stopping && bh_hci_idle(&s->hci))
		bh_loop_quit(s->loop);
	if (s->timer > 0)
		bh_loop_cancel(s->loop, s->timer);
	s->timer = 0;
	uint64_t a = bh_hci_next(&s->hci), b = bh_disc_next(&s->disc), next = a < b ? a : b;
	// A controller that will not initialize is opened afresh later.
	if (s->transport && s->hci.state == BH_HCI_FAILED && !s->hci.retry_at)
		next = 0;
	if (next != UINT64_MAX)
		s->timer = bh_loop_timer(s->loop, next, on_timer, s);
}

static void on_timer(void *arg)
{
	struct bh_service *s = arg;
	s->timer = 0;
	if (s->transport && s->hci.state == BH_HCI_FAILED && !s->hci.retry_at) {
		lose_controller(s);
	} else {
		uint64_t now = bh_now_ns();
		bh_hci_tick(&s->hci, now);
		bh_disc_tick(&s->disc, now);
	}
	settle(s);
}

// ---- the controller core's callbacks ----
// Keys and passkeys are printed as **.
static void trace(struct bh_service *s, char way, const uint8_t *p, size_t len)
{
	size_t from = 0, n = 0;
	bh_trace_secret(&s->traced, way == '<', p, len, &from, &n);
	fputc(way, stderr);
	for (size_t i = 0; i < len; i++) {
		if (i >= from && i - from < n)
			fputs(" **", stderr);
		else
			fprintf(stderr, " %02x", p[i]);
	}
	fputc('\n', stderr);
}

static int hci_send(void *ctx, const uint8_t *h4, size_t len)
{
	struct bh_service *s = ctx;
	if (s->trace)
		trace(s, '<', h4, len);
	return s->transport && bh_transport_send(s->transport, h4, len) == 0 ? 0 : -1;
}

static void hci_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	struct bh_service *s = ctx;
	bh_disc_cmd_done(&s->disc, cookie, op, status, ret, len, bh_now_ns());
}

static void hci_event(void *ctx, uint8_t code, const uint8_t *p, size_t len)
{
	struct bh_service *s = ctx;
	bh_disc_event(&s->disc, code, p, len, bh_now_ns());
}

static void hci_state(void *ctx, enum bh_hci_state state)
{
	struct bh_service *s = ctx;
	bh_disc_hci_state(&s->disc, state, bh_now_ns());
	if (state == BH_HCI_READY && !s->present)
		set_present(s, true);
	else
		changed(s);
}

// ---- discovery's callbacks ----
static void disc_device(void *ctx, const struct bh_device *d, enum bh_dev_change c)
{
	struct bh_service *s = ctx;
	for (unsigned i = 0; i < s->n_cb; i++)
		if (s->cb[i].device)
			s->cb[i].device(s->cb[i].ctx, d, c);
}

static void disc_active(void *ctx, bool on)
{
	(void)on;
	changed(ctx);
}

static void disc_random(void *ctx, size_t len)
{
	struct bh_service *s = ctx;
	uint8_t buf[16];
	if (len <= sizeof buf && getrandom(buf, len, GRND_NONBLOCK) == (ssize_t)len)
		bh_disc_random(&s->disc, buf, len, bh_now_ns());
	else
		bh_disc_random(&s->disc, buf, 0, bh_now_ns()); // discovery asks again
}

// ---- the transport ----
static void open_controller(void *arg);

static void later(struct bh_service *s)
{
	if (!s->reopen && !s->stopping)
		s->reopen = bh_loop_timer(s->loop, bh_now_ns() + REOPEN_NS, open_controller, s);
}

static void lose_controller(struct bh_service *s)
{
	memset(s->votes, 0, sizeof s->votes);
	bh_disc_reset(&s->disc);
	set_present(s, false);
	bh_transport_close(s->transport);
	s->transport = NULL;
	s->rfkill = false;
	bh_hci_link(&s->hci, false, bh_now_ns());
	apply_block(s); // what blocked this controller says nothing about the next
	if (s->stopping)
		bh_loop_quit(s->loop);
	later(s);
}

static void t_rx(void *ctx, const uint8_t *h4, size_t len)
{
	struct bh_service *s = ctx;
	if (s->trace)
		trace(s, '>', h4, len);
	bh_hci_rx(&s->hci, h4, len, bh_now_ns());
	settle(s);
}

static void t_link(void *ctx, bool up)
{
	struct bh_service *s = ctx;
	bh_hci_link(&s->hci, up, bh_now_ns());
	settle(s);
}

static void t_blocked(void *ctx, bool blocked)
{
	struct bh_service *s = ctx;
	s->rfkill = blocked;
	if (blocked) {
		memset(s->votes, 0, sizeof s->votes);
		bh_disc_stop(&s->disc, bh_now_ns());
	}
	apply_block(s);
	changed(s);
	settle(s);
}

static void t_lost(void *ctx)
{
	struct bh_service *s = ctx;
	bh_hci_lost(&s->hci, bh_now_ns());
	settle(s);
}

static void t_gone(void *ctx)
{
	struct bh_service *s = ctx;
	lose_controller(s);
	settle(s);
}

static void open_controller(void *arg)
{
	struct bh_service *s = arg;
	const struct bh_transport_cb cb = { s, t_rx, t_link, t_blocked, t_lost, t_gone };
	s->reopen = 0;
	int err;
	s->transport = bh_transport_open(s->loop, s->spec, &cb, &err);
	if (s->transport)
		return;
	if (err == -ENOTRECOVERABLE) { // a channel that was handed to us, and is used up
		fprintf(stderr, "bluehend: %s: no channel to use, and it cannot be opened again; ending\n", s->spec);
		s->failed = true;
		bh_loop_quit(s->loop);
		return;
	}
	later(s);
}

// ---- for the front ends ----
struct bh_service *bh_service_new(struct bh_loop *loop, const char *controller, bool trace_packets)
{
	struct bh_service *s = calloc(1, sizeof *s);
	if (!s)
		return NULL;
	s->loop = loop;
	s->spec = controller;
	s->trace = trace_packets;
	const struct bh_hci_io hio = { .ctx = s, .send = hci_send, .cmd_done = hci_done, .event = hci_event,
				       .state = hci_state };
	bh_hci_init(&s->hci, &hio);
	const struct bh_disc_io dio = { .ctx = s, .device = disc_device, .active = disc_active, .random = disc_random };
	bh_disc_init(&s->disc, &s->hci, &dio);
	char host[256] = "";
	if (gethostname(host, sizeof host - 1) != 0)
		host[0] = 0;
	bh_utf8_clean(s->adapter.name, sizeof s->adapter.name, (const uint8_t *)host, strlen(host));
	bh_hci_set_name(&s->hci, s->adapter.name, strlen(s->adapter.name));
	return s;
}

bool bh_service_failed(const struct bh_service *s) { return s->failed; }

void bh_service_free(struct bh_service *s)
{
	if (s->timer > 0)
		bh_loop_cancel(s->loop, s->timer);
	if (s->reopen > 0)
		bh_loop_cancel(s->loop, s->reopen);
	bh_transport_close(s->transport);
	free(s);
}

void bh_service_start(struct bh_service *s)
{
	open_controller(s);
	if (!s->transport && !s->failed)
		fprintf(stderr, "bluehend: no controller yet, waiting for it\n");
}

static void give_up(void *arg) { bh_loop_quit(((struct bh_service *)arg)->loop); }

void bh_service_shutdown(struct bh_service *s)
{
	if (s->stopping)
		return;
	memset(s->votes, 0, sizeof s->votes);
	bh_disc_stop(&s->disc, bh_now_ns());
	s->stopping = true;
	if (!s->transport) {
		bh_loop_quit(s->loop);
		return;
	}
	bh_hci_block(&s->hci, true, bh_now_ns()); // ends with HCI_Reset
	bh_loop_timer(s->loop, bh_now_ns() + SHUTDOWN_NS, give_up, s);
	settle(s);
}

int bh_service_listen(struct bh_service *s, const struct bh_service_cb *cb)
{
	if (s->n_cb >= LISTENERS)
		return -ENOBUFS;
	s->cb[s->n_cb++] = *cb;
	return 0;
}

const struct bh_adapter *bh_service_adapter(const struct bh_service *s) { return s->present ? &s->adapter : NULL; }

static struct vote *vote_of(struct bh_service *s, const void *client)
{
	for (unsigned i = 0; i < BH_CLIENTS_MAX; i++)
		if (s->votes[i].client == client)
			return &s->votes[i];
	return NULL;
}

// Starts, changes or stops discovery to match the votes.
static int apply_votes(struct bh_service *s)
{
	bool classic = false, le = false;
	for (unsigned i = 0; i < BH_CLIENTS_MAX; i++) {
		if (s->votes[i].client) {
			classic |= s->votes[i].classic;
			le |= s->votes[i].le;
		}
	}
	int rc = 0;
	if (!classic && !le)
		bh_disc_stop(&s->disc, bh_now_ns());
	else
		rc = bh_disc_start(&s->disc, classic, le, bh_now_ns()) ? -EINVAL : 0;
	changed(s);
	return rc;
}

int bh_service_power(struct bh_service *s, bool on)
{
	if (!s->present)
		return -ENODEV;
	if (on && s->rfkill)
		return -ERFKILL;
	s->user_off = !on;
	if (!on) {
		memset(s->votes, 0, sizeof s->votes);
		bh_disc_stop(&s->disc, bh_now_ns());
	}
	apply_block(s);
	changed(s);
	settle(s);
	return 0;
}

int bh_service_discover(struct bh_service *s, const void *client, bool classic, bool le)
{
	if (!s->present)
		return -ENODEV;
	if (s->hci.state != BH_HCI_READY)
		return -ENETDOWN;
	struct vote *v = vote_of(s, client);
	bool had = v != NULL;
	if (!v)
		v = vote_of(s, NULL);
	if (!v)
		return -ENOBUFS;
	struct vote old = *v;
	*v = (struct vote){ client, classic, le };
	int rc = apply_votes(s);
	if (rc) {
		*v = had ? old : (struct vote){ 0 };
		apply_votes(s);
	}
	settle(s);
	return rc;
}

bool bh_service_voted(const struct bh_service *s, const void *client)
{
	return client && vote_of((struct bh_service *)s, client);
}

int bh_service_undiscover(struct bh_service *s, const void *client)
{
	struct vote *v = client ? vote_of(s, client) : NULL;
	if (!v)
		return -ENOENT;
	*v = (struct vote){ 0 };
	apply_votes(s);
	settle(s);
	return 0;
}

void bh_service_client_gone(struct bh_service *s, const void *client) { bh_service_undiscover(s, client); }

int bh_service_forget(struct bh_service *s, const struct bh_device *d)
{
	uint8_t addr[6];
	memcpy(addr, d->addr, 6);
	int rc = bh_disc_remove(&s->disc, addr, d->random) ? -ENOENT : 0;
	settle(s);
	return rc;
}

void bh_service_each(struct bh_service *s, void (*fn)(void *, const struct bh_device *), void *ctx)
{
	bh_disc_each(&s->disc, fn, ctx);
}

static void count_device(void *ctx, const struct bh_device *d)
{
	(void)d;
	++*(unsigned *)ctx;
}

struct bh_service_stats bh_service_stats(struct bh_service *s)
{
	struct bh_service_stats st = { 0, s->hci.st.init_done ? s->hci.st.init_done - 1 : 0, s->hci.st.cmds_timeout };
	bh_disc_each(&s->disc, count_device, &st.devices);
	return st;
}
