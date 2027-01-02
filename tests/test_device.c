// The device manager: the daemon's whole service, its key store on disk and all, against
// other devices over btsim's air. The event loop and the clock are this file's, so time
// is made up: nothing here waits for it. Only the key store's thread is real, and the
// world stands still until it has answered. The other devices are stacks put together
// from the library (a classic one and an LE peripheral), or a second service.
#include "air.h"
#include "bluehen/crypto.h"
#include "bluehen/transport.h"
#include "check.h"
#include "core/hci_wire.h"
#include "core/secret.h"
#include "proto/att.h"
#include "proto/l2cap.h"
#include "proto/sdp.h"
#include "proto/smp.h"
#include "core/ssp.h"
#include "rt/clock.h"
#include "rt/loop.h"
#include "service_int.h"
#include <dirent.h>
#include <errno.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#define MS UINT64_C(1000000)
#define SEC (1000 * MS)
static uint64_t now = 1000 * SEC;
uint64_t bh_now_ns(void) { return now; }

// ---- the event loop ----
#define TIMERS 32
struct bh_loop {
	struct {
		int id;
		uint64_t at;
		bh_fn fn;
		void *arg;
	} timer[TIMERS];
	struct {
		int fd;
		bh_fd_fn fn;
		void *arg;
	} watch[4];
	int next_id;
	bool quit;
};
int bh_loop_fd(struct bh_loop *l, int fd, unsigned events, bh_fd_fn fn, void *arg)
{
	for (unsigned i = 0; i < 4; i++)
		if (l->watch[i].fn && l->watch[i].fd == fd) {
			l->watch[i].fn = events ? fn : NULL;
			l->watch[i].arg = arg;
			return 0;
		}
	for (unsigned i = 0; events && i < 4; i++)
		if (!l->watch[i].fn) {
			l->watch[i].fd = fd;
			l->watch[i].fn = fn;
			l->watch[i].arg = arg;
			return 0;
		}
	CHECK(!events);
	return 0;
}
int bh_loop_timer(struct bh_loop *l, uint64_t at, bh_fn fn, void *arg)
{
	for (unsigned i = 0; i < TIMERS; i++)
		if (!l->timer[i].id) {
			l->timer[i].id = ++l->next_id;
			l->timer[i].at = at;
			l->timer[i].fn = fn;
			l->timer[i].arg = arg;
			return l->timer[i].id;
		}
	CHECK(!"no timer left");
	return -ENOMEM;
}
void bh_loop_cancel(struct bh_loop *l, int id)
{
	for (unsigned i = 0; i < TIMERS; i++)
		if (l->timer[i].id == id)
			l->timer[i].id = 0;
}
void bh_loop_quit(struct bh_loop *l) { l->quit = true; }
int bh_loop_post(struct bh_loop *l, bh_fn fn, void *arg) { return bh_loop_timer(l, now, fn, arg) > 0 ? 0 : -ENOMEM; }

// ---- the key store's disk ----
static atomic_bool disk_full, disk_keeps; // saving fails; deleting fails (the store may have a thread)
static ssize_t t_write(int fd, const void *p, size_t n)
{
	if (disk_full) {
		errno = ENOSPC;
		return -1;
	}
	return write(fd, p, n);
}
static int t_unlink(int dir, const char *path, int flags)
{
	if (disk_keeps && path[0] != '.') {
		errno = EIO;
		return -1;
	}
	return unlinkat(dir, path, flags);
}
static int t_sync(int fd)
{
	(void)fd;
	return 0;
}
static struct bh_store_sys disk;

// ---- packets on their way ----
#define QN 1024
struct queue {
	struct {
		bool to_host;
		size_t n;
		uint8_t b[300];
	} e[QN];
	unsigned head, tail;
};
static void push(struct queue *q, bool to_host, const uint8_t *p, size_t n)
{
	CHECK(q->tail - q->head < QN && n <= sizeof q->e[0].b);
	q->e[q->tail % QN].to_host = to_host;
	q->e[q->tail % QN].n = n;
	memcpy(q->e[q->tail % QN].b, p, n);
	q->tail++;
}

// ---- the computers: bluehend's service ----
#define ASKS 8
struct box {
	struct bh_loop loop;
	struct btsim sim;
	struct btsim_cfg cfg;
	struct queue q;
	struct bh_service *s;
	struct bh_transport *port;
	const char spec[8];
	char dir[64];
	bool present, unplugged, hold_disk;
	// the asker, of requests and of incoming pairing
	struct bh_asker asker;
	int answer; // 0 none, 1 yes, 2 no
	enum bh_io_cap cap;
	int n_ask, n_cancel, n_failed_told, n_identified;
	uint8_t was[6], now_is[6];
	enum bh_pair_result failed_told;
	enum bh_ask asked;
	uint32_t asked_value;
	uint8_t asked_addr[6];
	bool asked_keys; // the record the asker saw had a key in it
	// what must not happen
	int connected_while_scanning, connects;
	uint64_t connect_at[64];
};
static struct box box[2] = { { .spec = "sim:0" }, { .spec = "sim:1" } };
#define A (&box[0])
#define Z (&box[1])
static struct btsim_air air;

static int box_open(struct bh_transport *t, struct bh_loop *l, const char *arg);
static int box_send(struct bh_transport *t, const uint8_t *p, size_t n)
{
	struct box *b = t->impl;
	push(&b->q, false, p, n);
	return 0;
}
static void box_close(struct bh_transport *t)
{
	struct box *b = t->impl;
	b->port = NULL;
}
static const struct bh_transport_ops sim_ops = { "sim", box_open, box_send, box_close };
static void box_up(void *arg)
{
	struct box *b = arg;
	if (b->port)
		b->port->cb.link(b->port->cb.ctx, true);
}
static int box_open(struct bh_transport *t, struct bh_loop *l, const char *arg)
{
	struct box *b = &box[arg[0] == '1'];
	(void)l;
	if (b->unplugged)
		return -ENOENT;
	t->impl = b;
	b->port = t;
	CHECK(l == &b->loop);
	bh_loop_timer(l, now, box_up, b);
	return 0;
}
static int from_box_sim(void *ctx, const uint8_t *p, size_t n)
{
	struct box *b = ctx;
	push(&b->q, true, p, n);
	return 0;
}

static void on_ask(void *ctx, const struct bh_record *r, enum bh_ask ask, uint32_t value);
static void on_cancel(void *ctx) { ((struct box *)ctx)->n_cancel++; }
static void on_adapter(void *ctx, bool present) { ((struct box *)ctx)->present = present; }
static void on_told_failed(void *ctx, const struct bh_device *d, enum bh_pair_result r)
{
	struct box *b = ctx;
	CHECK(d != NULL);
	b->n_failed_told++;
	b->failed_told = r;
}

static void on_identified(void *ctx, const struct bh_device *was, const struct bh_device *is)
{
	struct box *b = ctx;
	b->n_identified++;
	memcpy(b->was, was->addr, 6);
	memcpy(b->now_is, is->addr, 6);
	CHECK(is->bonded);
}

// ---- the other devices ----
struct peer {
	struct btsim sim;
	struct btsim_cfg cfg;
	struct queue q;
	struct bh_hci hci;
	struct bh_links links;
	struct bh_l2cap l2cap;
	struct bh_smp smp;
	struct bh_ssp ssp;
	struct bh_att att;
	struct bh_sdp sdp;
	struct bh_bond bonds[4];
	uint8_t addr[6];
	bool le, advertise, adv_random, pairable, refuse, mute, deaf_to_keys, drop_links;
	uint8_t adv_addr[6]; // what it advertises from (LE)
	enum bh_io_cap cap;
	uint16_t handle;
	int n_up, n_down, n_ask, n_done, n_channel_open, n_channel_refused;
	int deaf_after; // not 0: of what comes by LE it hears one packet less than this, and then nothing
	enum bh_pair_result result;
	uint32_t shown; // the number we were shown, for the other side to type
	// Not 0: when it pairs it also gives an identity, with an IRK of this byte; 1: of zeroes.
	uint8_t gives_irk;
	// With gives_irk: not our own identity but this one, of this kind.
	const uint8_t *claims;
	bool claims_random;
	bool old; // older than Bluetooth 2.1: it answers a PIN request itself
	struct bh_services browsed;
	int n_browsed;
	char gatt_name[BH_NAME_MAX + 1];
};
static struct peer peer[3];
#define C1 (&peer[0]) // classic headphones
#define K (&peer[1])  // an LE keyboard
static unsigned n_peers;

static struct bh_bond *peer_bond_slot(struct peer *p, const uint8_t addr[6], bool random)
{
	for (unsigned i = 0; i < 4; i++) {
		struct bh_bond *b = &p->bonds[i];
		if ((b->has_link_key || b->has_ltk || b->has_local_ltk) && b->random == random &&
		    !memcmp(b->addr, addr, 6))
			return b;
	}
	return NULL;
}
static const struct bh_bond *peer_bond(void *ctx, const uint8_t addr[6], bool random)
{
	return peer_bond_slot(ctx, addr, random);
}
static bool bonded_any(const struct peer *p)
{
	for (unsigned i = 0; i < 4; i++)
		if (p->bonds[i].has_link_key || p->bonds[i].has_ltk || p->bonds[i].has_local_ltk)
			return true;
	return false;
}
static void forget_bonds(struct peer *p) { memset(p->bonds, 0, sizeof p->bonds); }
static void peer_done(void *ctx, uint16_t handle, enum bh_pair_result r, const struct bh_bond *b)
{
	struct peer *p = ctx;
	(void)handle;
	p->n_done++;
	p->result = r;
	if (r == BH_PAIR_OK && b) {
		struct bh_bond *k = peer_bond_slot(p, b->addr, b->random);
		for (unsigned i = 0; !k && i < 4; i++)
			if (!p->bonds[i].has_link_key && !p->bonds[i].has_ltk && !p->bonds[i].has_local_ltk)
				k = &p->bonds[i];
		if (k)
			*k = *b;
	}
}
static void peer_answer(struct peer *p, uint16_t handle, bool yes, uint32_t passkey)
{
	const struct bh_link *l = bh_link_find(&p->links, handle);
	if (l && l->kind == BH_LE)
		bh_smp_answer(&p->smp, handle, yes, passkey, now);
	else
		bh_ssp_answer(&p->ssp, handle, yes, passkey, now);
}
static void peer_ask(void *ctx, uint16_t handle, enum bh_ask ask, uint32_t value)
{
	struct peer *p = ctx;
	p->n_ask++;
	if (ask == BH_SHOW_PASSKEY || ask == BH_SHOW_PIN) {
		p->shown = value;
		return;
	}
	if (ask == BH_ASK_COMPARE)
		p->shown = value;
	if (p->mute)
		return;
	if (ask == BH_ASK_TYPE_PIN) {
		bh_ssp_answer_pin(&p->ssp, handle, "1234", 4, now);
		return;
	}
	peer_answer(p, handle, !p->refuse, ask == BH_ASK_TYPE_PASSKEY ? A->asked_value : 0);
}

static int peer_to_controller(void *ctx, const uint8_t *h4, size_t len)
{
	struct peer *p = ctx;
	uint8_t copy[300];
	// The Identity Information and Identity Address Information it sends anyway (with
	// an IRK of zeroes) are made to say who it is.
	if (p->gives_irk && len >= 16 && h4[0] == BH_H4_ACL && h4[7] == 6 && (h4[9] == 0x08 || h4[9] == 0x09)) {
		memcpy(copy, h4, len);
		if (h4[9] == 0x08) {
			memset(copy + 10, p->gives_irk == 1 ? 0 : p->gives_irk, 16);
		} else {
			copy[10] = p->claims ? p->claims_random : 1;
			memcpy(copy + 11, p->claims ? p->claims : p->addr, 6);
		}
		h4 = copy;
	}
	push(&p->q, false, h4, len);
	return 0;
}
static int from_peer_sim(void *ctx, const uint8_t *h4, size_t len)
{
	struct peer *p = ctx;
	push(&p->q, true, h4, len);
	return 0;
}
static void p_cmd(struct peer *p, uint16_t op, const void *d, size_t n) { CHECK(bh_hci_cmd(&p->hci, op, d, n, 0x100) == 0); }
static void advertise(struct peer *p)
{
	if (!p->le || !p->advertise || p->hci.state != BH_HCI_READY)
		return;
	const uint8_t off = 0, on = 1;
	p_cmd(p, 0x200A, &off, 1);
	if (p->adv_random)
		p_cmd(p, 0x2005, p->adv_addr, 6);
	const uint8_t par[15] = { 0x20, 0, 0x30, 0, 0, p->adv_random, 0, 0, 0, 0, 0, 0, 0, 7 };
	p_cmd(p, 0x2006, par, sizeof par);
	const uint8_t data[32] = { 9, 2, 0x01, 0x06, 5, 0x09, 'K', 'e', 'y', 's' };
	p_cmd(p, 0x2008, data, sizeof data);
	p_cmd(p, 0x200A, &on, 1);
}
static void stop_advertising(struct peer *p)
{
	const uint8_t off = 0;
	p->advertise = false;
	p_cmd(p, 0x200A, &off, 1);
}
static void ph_done(void *ctx, uint32_t cookie, uint16_t op, int status, const uint8_t *ret, size_t len)
{
	struct peer *p = ctx;
	bh_links_cmd_done(&p->links, cookie, op, status, ret, len, now);
	bh_ssp_cmd_done(&p->ssp, cookie, op, status, ret, len, now);
}
static void ph_event(void *ctx, uint8_t code, const uint8_t *e, size_t len)
{
	struct peer *p = ctx;
	if (code == 0x16 && p->old) { // PIN Code Request
		uint8_t reply[23] = { 0 };
		memcpy(reply, e, 6);
		reply[6] = 4;
		memcpy(reply + 7, "1234", 4);
		p_cmd(p, 0x040D, reply, sizeof reply);
		return;
	}
	if (code == 0x17 && p->deaf_to_keys) // Link Key Request: never answered
		return;
	bh_links_event(&p->links, code, e, len, now);
	if (p->old) { // no Simple Pairing: nothing for the library's pairing to do
		if (code == 0x17)
			p_cmd(p, 0x040C, e, 6); // Link Key Request Negative Reply
		return;
	}
	bh_ssp_event(&p->ssp, code, e, len, now);
}
static void ph_state(void *ctx, enum bh_hci_state s)
{
	struct peer *p = ctx;
	bh_links_hci_state(&p->links, s, now);
	bh_ssp_hci_state(&p->ssp, s, now);
}
static void ph_acl(void *ctx, uint16_t handle, uint16_t flags, const uint8_t *d, size_t n)
{
	struct peer *p = ctx;
	bh_links_acl(&p->links, handle, flags, d, n, now);
}
static void pl_up(void *ctx, const struct bh_link *l)
{
	struct peer *p = ctx;
	p->n_up++;
	p->handle = l->handle;
	// The library's links call a peripheral by the controller's own address; this one
	// advertises under another, which is what pairing has to use.
	for (unsigned i = 0; l->kind == BH_LE && !l->outgoing && i < BH_CONN_MAX; i++)
		if (p->links.slots[i].pub.handle == l->handle) {
			memcpy(p->links.slots[i].pub.own_addr, p->adv_addr, 6);
			p->links.slots[i].pub.own_random = p->adv_random;
		}
	bh_l2cap_link_up(&p->l2cap, l, now);
	if (p->drop_links)
		bh_link_disconnect(&p->links, l->handle, BH_ST_REMOTE_USER_TERMINATED, now);
}
static void pl_down(void *ctx, const struct bh_link *l, uint8_t reason)
{
	struct peer *p = ctx;
	(void)reason;
	p->n_down++;
	p->handle = 0;
	bh_ssp_link_down(&p->ssp, l->handle, now);
	bh_l2cap_link_down(&p->l2cap, l->handle, now);
	advertise(p);
}
static bool pl_accept(void *ctx, const uint8_t addr[6], uint32_t cod)
{
	(void)ctx, (void)addr, (void)cod;
	return true;
}
static void pl_encrypted(void *ctx, const struct bh_link *l, int status)
{
	struct peer *p = ctx;
	if (l->kind == BH_CLASSIC)
		bh_ssp_encrypted(&p->ssp, l, status, now);
	else
		bh_smp_encrypted(&p->smp, l, status, now);
}
static void pl_ltk(void *ctx, const struct bh_link *l, const uint8_t rand[8], uint16_t ediv)
{
	struct peer *p = ctx;
	bh_smp_ltk_wanted(&p->smp, l, rand, ediv, now);
}
static void pl_acl(void *ctx, const struct bh_link *l, bool first, const uint8_t *d, size_t n)
{
	struct peer *p = ctx;
	if (l->kind == BH_LE && p->deaf_after && (p->deaf_after == 1 || !--p->deaf_after))
		return;
	bh_l2cap_acl(&p->l2cap, l->handle, first, d, n, now);
}

// The device's software starts: fresh, but with the bonds it had.
static void peer_boot(struct peer *p)
{
	const struct bh_hci_io hio = { .ctx = p, .send = peer_to_controller, .cmd_done = ph_done, .event = ph_event,
				       .state = ph_state, .acl_rx = ph_acl };
	bh_hci_init(&p->hci, &hio);
	const struct bh_link_io lio = { .ctx = p, .up = pl_up, .down = pl_down, .accept = pl_accept,
					.encrypted = pl_encrypted, .ltk_wanted = pl_ltk, .acl = pl_acl };
	bh_links_init(&p->links, &p->hci, &lio);
	bh_l2cap_init(&p->l2cap, &p->hci, &p->links);
	const struct bh_pair_io pio = { .ctx = p, .ask = peer_ask, .done = peer_done, .bond = peer_bond };
	bh_ssp_init(&p->ssp, &p->links, &pio, bh_crypto_openssl());
	bh_smp_init(&p->smp, &p->l2cap, &p->links, bh_crypto_openssl(), &pio);
	bh_att_init(&p->att, &p->l2cap, &p->links, "Keys", 0x03C1);
	bh_sdp_init(&p->sdp, &p->l2cap, NULL);
	p->q.head = p->q.tail = 0;
	bh_hci_link(&p->hci, true, now);
}
static bool run(uint64_t ns);
static void peer_ready(struct peer *p)
{
	CHECK(p->hci.state == BH_HCI_READY);
	if (!p->le)
		CHECK(bh_link_connectable(&p->links, true, true) == 0);
	else
		CHECK(bh_link_connectable(&p->links, true, false) == 0);
	bh_ssp_pairable(&p->ssp, p->pairable, p->cap);
	bh_smp_pairable(&p->smp, p->pairable, p->cap);
	advertise(p);
}
static struct peer *new_peer(bool le, uint8_t id)
{
	struct peer *p = &peer[n_peers++];
	memset(p, 0, sizeof *p);
	p->le = le;
	p->advertise = le;
	p->pairable = true;
	p->cap = BH_IO_NONE;
	uint8_t addr[6] = { id, 0x21, 0x32, 0x43, 0x54, le ? 0xC5 : 0x65 };
	memcpy(p->addr, addr, 6);
	memcpy(p->cfg.addr, addr, 6);
	if (le) { // it calls itself by its static random address
		p->cfg.addr[5] = 0x11;
		p->adv_random = true;
		memcpy(p->adv_addr, addr, 6);
	}
	btsim_init(&p->sim, &p->cfg, from_peer_sim, p);
	btsim_air_join(&air, &p->sim);
	bh_hci_set_name(&p->hci, "", 0);
	peer_boot(p);
	bh_hci_set_name(&p->hci, le ? "Keys" : "Speaker", le ? 4 : 7);
	return p;
}
// Switched off: the radio is gone from the air at once.
static void peer_off(struct peer *p)
{
	btsim_power_off(&p->sim);
	p->q.head = p->q.tail = 0;
	bh_hci_link(&p->hci, false, now);
}
static void peer_on(struct peer *p)
{
	peer_boot(p);
	run(100 * MS);
	peer_ready(p);
	run(100 * MS);
}

// ---- the world ----
static void box_connect_check(struct box *b, const uint8_t *p, size_t n)
{
	if (n < 4 || p[0] != BH_H4_COMMAND)
		return;
	uint16_t op = (uint16_t)(p[1] | p[2] << 8);
	if (op != BH_OP_CREATE_CONNECTION && op != BH_OP_LE_CREATE_CONNECTION)
		return;
	if (b->connects < 64)
		b->connect_at[b->connects] = now;
	b->connects++;
	// no scan of any kind and no inquiry while a connection is being made
	b->connected_while_scanning += b->sim.scan.enabled || b->sim.inquiry.running || b->sim.name_req.pending;
}
// Passes one packet on. False: none is on its way.
static bool deliver(void)
{
	for (unsigned i = 0; i < 2; i++) {
		struct box *b = &box[i];
		if (b->q.head == b->q.tail)
			continue;
		unsigned k = b->q.head++ % QN;
		size_t n = b->q.e[k].n;
		uint8_t p[300];
		memcpy(p, b->q.e[k].b, n);
		if (!b->q.e[k].to_host) {
			box_connect_check(b, p, n);
			btsim_rx(&b->sim, p, n, now);
		} else if (b->port) {
			b->port->cb.rx(b->port->cb.ctx, p, n);
		}
		return true;
	}
	for (unsigned i = 0; i < n_peers; i++) {
		struct peer *p = &peer[i];
		if (p->q.head == p->q.tail)
			continue;
		unsigned k = p->q.head++ % QN;
		size_t n = p->q.e[k].n;
		uint8_t d[300];
		memcpy(d, p->q.e[k].b, n);
		if (!p->q.e[k].to_host)
			btsim_rx(&p->sim, d, n, now);
		else
			bh_hci_rx(&p->hci, d, n, now);
		return true;
	}
	return false;
}
// What the store's thread has finished: waited for, so that every run is the same.
static bool disk_answers(void)
{
	bool any = false;
	for (unsigned i = 0; i < 2; i++) {
		struct box *b = &box[i];
		while (b->s && !b->hold_disk && bh_service_saving(b->s)) {
			struct pollfd f[4];
			unsigned n = 0, at[4];
			for (unsigned w = 0; w < 4; w++)
				if (b->loop.watch[w].fn) {
					f[n] = (struct pollfd){ b->loop.watch[w].fd, POLLIN, 0 };
					at[n++] = w;
				}
			if (!n || poll(f, n, 10000) <= 0) {
				CHECK(!"the key store does not answer");
				return any;
			}
			for (unsigned k = 0; k < n; k++)
				if (f[k].revents && b->loop.watch[at[k]].fn)
					b->loop.watch[at[k]].fn(b->loop.watch[at[k]].arg, BH_IN);
			any = true;
		}
	}
	return any;
}
static void earlier(uint64_t *best, uint64_t at)
{
	if (at < *best)
		*best = at;
}
static uint64_t peer_next(const struct peer *p)
{
	uint64_t best = btsim_next(&p->sim);
	if (p->hci.state != BH_HCI_DOWN) {
		earlier(&best, bh_hci_next(&p->hci));
		earlier(&best, bh_links_next(&p->links));
		earlier(&best, bh_l2cap_next(&p->l2cap));
		earlier(&best, bh_ssp_next(&p->ssp));
		earlier(&best, bh_smp_next(&p->smp));
		earlier(&best, bh_att_next(&p->att));
		earlier(&best, bh_sdp_next(&p->sdp));
	}
	return best;
}
static void peer_tick(struct peer *p)
{
	btsim_tick(&p->sim, now);
	if (p->hci.state == BH_HCI_DOWN)
		return;
	bh_hci_tick(&p->hci, now);
	bh_links_tick(&p->links, now);
	bh_l2cap_tick(&p->l2cap, now);
	bh_ssp_tick(&p->ssp, now);
	bh_smp_tick(&p->smp, now);
	bh_att_tick(&p->att, now);
	bh_sdp_tick(&p->sdp, now);
}
static unsigned long spins;
// One step, going no further than `end`. False: nothing more happens by then.
static bool step(uint64_t end)
{
	if (deliver() || disk_answers())
		return true;
	uint64_t next = UINT64_MAX;
	for (unsigned i = 0; i < 2; i++) {
		struct box *b = &box[i];
		for (unsigned t = 0; t < TIMERS; t++)
			if (b->loop.timer[t].id)
				earlier(&next, b->loop.timer[t].at);
		earlier(&next, btsim_next(&b->sim));
	}
	for (unsigned i = 0; i < n_peers; i++)
		earlier(&next, peer_next(&peer[i]));
	if (next > end) {
		now = end;
		return false;
	}
	if (next > now) {
		now = next;
		spins = 0;
	}
	if (++spins > 2000) {
		CHECK(!"something asks to be ticked again and again");
		for (unsigned i = 0; i < 2; i++)
			memset(box[i].loop.timer, 0, sizeof box[i].loop.timer);
		return false;
	}
	for (unsigned i = 0; i < 2; i++) {
		struct box *b = &box[i];
		btsim_tick(&b->sim, now);
		for (unsigned t = 0; t < TIMERS; t++)
			if (b->loop.timer[t].id && b->loop.timer[t].at <= now) {
				bh_fn fn = b->loop.timer[t].fn;
				void *arg = b->loop.timer[t].arg;
				b->loop.timer[t].id = 0;
				fn(arg);
			}
	}
	for (unsigned i = 0; i < n_peers; i++)
		peer_tick(&peer[i]);
	return true;
}
// Lets `ns` pass. Always true, so that it can be chained.
static bool run(uint64_t ns)
{
	uint64_t end = now + ns;
	for (unsigned long i = 0; step(end); i++)
		if (i > 2000000) {
			CHECK(!"the world never rests");
			break;
		}
	now = end;
	return true;
}
// Runs until cond, for at most `ns`.
#define UNTIL(cond, ns)                                                                                              \
	do {                                                                                                         \
		uint64_t end_ = now + (ns);                                                                          \
		for (unsigned long i_ = 0; !(cond) && i_ < 2000000 && step(end_); i_++)                              \
			;                                                                                            \
	} while (0)

// ---- asking the computer's person ----
static void do_answer(struct box *b, const struct bh_device *d);
static bool find(struct box *b, const uint8_t addr[6], struct bh_device *out);
static void on_ask(void *ctx, const struct bh_record *r, enum bh_ask ask, uint32_t value)
{
	struct box *b = ctx;
	b->n_ask++;
	b->asked = ask;
	b->asked_value = value;
	memcpy(b->asked_addr, r->bond.addr, 6);
	struct bh_bond none = { 0 };
	memcpy(none.addr, r->bond.addr, 6);
	none.random = r->bond.random;
	b->asked_keys |= memcmp(&none, &r->bond, sizeof none) != 0;
	struct bh_device d;
	if (find(b, r->bond.addr, &d))
		do_answer(b, &d);
}
static void do_answer(struct box *b, const struct bh_device *d)
{
	if (!b->answer || b->asked == BH_SHOW_PASSKEY || b->asked == BH_SHOW_PIN || b->asked == BH_SHOW_PROGRESS)
		return;
	if (b->asked == BH_ASK_TYPE_PIN)
		bh_dev_answer_pin(b->s, d, b->answer == 1 ? "1234" : NULL);
	else
		bh_dev_answer(b->s, d, b->answer == 1, b->asked == BH_ASK_TYPE_PASSKEY ? peer[0].shown : 0);
}

// ---- what there is ----
static struct {
	const uint8_t *addr;
	struct bh_device *out;
	unsigned n, with_name;
} look;
static void look_at(void *ctx, const struct bh_device *d)
{
	(void)ctx;
	if (look.addr && !memcmp(d->addr, look.addr, 6)) {
		*look.out = *d;
		look.n++;
	}
	look.with_name += !look.addr && !strcmp(d->name, (const char *)look.out);
}
static bool find(struct box *b, const uint8_t addr[6], struct bh_device *out)
{
	look.addr = addr;
	look.out = out;
	look.n = 0;
	bh_service_each(b->s, look_at, NULL);
	return look.n == 1;
}
static unsigned named(struct box *b, const char *name)
{
	look.addr = NULL;
	look.out = (struct bh_device *)name;
	look.with_name = 0;
	bh_service_each(b->s, look_at, NULL);
	return look.with_name;
}
static struct bh_device dev(struct box *b, const uint8_t addr[6])
{
	struct bh_device d = { 0 };
	find(b, addr, &d);
	return d;
}
static struct bh_dev_info info(struct box *b, const uint8_t addr[6])
{
	struct bh_device d = dev(b, addr);
	struct bh_dev_info i = { 0 };
	bh_dev_info(b->s, &d, &i);
	return i;
}

// ---- results ----
struct res {
	int n, err;
	enum bh_pair_result result;
	uint64_t at;
};
static void on_res(void *arg, int err, enum bh_pair_result result)
{
	struct res *r = arg;
	r->n++;
	r->err = err;
	r->result = result;
	r->at = now;
	CHECK((err == 0) <= (result == BH_PAIR_OK));
}
static bool is(const struct res *r, int err) { return r->n == 1 && r->err == err; }
static bool ok(const struct res *r) { return r->n == 1 && r->err == 0 && r->result == BH_PAIR_OK; }

// ---- the key files ----
static void path_of(char *out, size_t n, const struct box *b, const uint8_t addr[6], bool random)
{
	const uint8_t *c = b->cfg.no_public_addr ? (const uint8_t[6]){ 0 } : b->cfg.addr;
	char ctrl[18], a[18];
	bh_addr_str(ctrl, c);
	bh_addr_str(a, addr);
	snprintf(out, n, "%s/%s/%s-%s", b->dir, ctrl, a, random ? "random" : "public");
}
static bool on_disk(struct box *b, const uint8_t addr[6], bool random, struct bh_record *r)
{
	char path[160];
	path_of(path, sizeof path, b, addr, random);
	int fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	static char text[BH_STORE_FILE_MAX];
	ssize_t n = read(fd, text, sizeof text);
	close(fd);
	const char *why;
	struct bh_record own;
	return n > 0 && !bh_record_parse(text, (size_t)n, r ? r : &own, &why);
}
static bool saved(struct box *b, const uint8_t addr[6], bool random)
{
	struct bh_record r;
	return on_disk(b, addr, random, &r) &&
	       (r.bond.has_link_key || r.bond.has_ltk || r.bond.has_local_ltk);
}
static void write_record(struct box *b, const struct bh_record *r)
{
	char path[160], text[BH_STORE_FILE_MAX];
	path_of(path, sizeof path, b, r->bond.addr, r->bond.random);
	int n = bh_record_format(r, text, sizeof text);
	CHECK(n > 0);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0 && write(fd, text, (size_t)n) == n);
	if (fd >= 0)
		close(fd);
}
// Everything in a directory, and it. Two levels, which is what the store makes.
static void clear_dir(const char *dir, int depth)
{
	DIR *d = opendir(dir);
	if (!d)
		return;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		char path[320];
		snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
		if (unlink(path) && depth)
			clear_dir(path, depth - 1);
	}
	closedir(d);
	rmdir(dir);
}

// ---- starting and stopping ----
static bool no_pin, bad_dir;
static const struct bh_crypto *box_crypto;
static void daemon_start(struct box *b)
{
	memset(&b->loop, 0, sizeof b->loop);
	b->q.head = b->q.tail = 0;
	b->present = b->hold_disk = false;
	b->s = bh_service_new(&b->loop, b->spec, false);
	CHECK(b->s != NULL);
	const struct bh_service_config cfg = { .state_dir = bad_dir ? "/nonexistent/x/y" : b->dir, .no_pin = no_pin,
					       .store_sys = &disk, .crypto = box_crypto };
	int rc = bh_service_setup(b->s, &cfg);
	CHECK(bad_dir ? rc < 0 : rc == 0);
	const struct bh_service_cb cb = { .ctx = b, .adapter = on_adapter, .failed = on_told_failed,
					 .identified = on_identified };
	CHECK(bh_service_listen(b->s, &cb) == 0);
	bh_service_start(b->s);
	UNTIL(b->present, 5 * SEC);
	run(200 * MS);
	CHECK(b->present);
}
static void set_asker(struct box *b, int answer, enum bh_io_cap cap)
{
	b->answer = answer;
	b->asker = (struct bh_asker){ .ctx = b, .cap = cap, .ask = on_ask, .cancel = on_cancel };
}
// As the daemon ends: shutdown, until the loop is told to stop, then free.
static void daemon_stop(struct box *b)
{
	if (!b->s)
		return;
	b->hold_disk = false;
	bh_service_shutdown(b->s);
	UNTIL(b->loop.quit, 5 * SEC);
	CHECK(b->loop.quit);
	bh_service_free(b->s);
	b->s = NULL;
	for (unsigned t = 0; t < TIMERS; t++)
		b->loop.timer[t].id = 0;
	run(100 * MS);
}
static void daemon_restart(struct box *b)
{
	daemon_stop(b);
	daemon_start(b);
	bh_service_asker(b->s, &b->asker);
}
static unsigned world_n;
static void world_end(void)
{
	for (unsigned i = 0; i < 2; i++) {
		daemon_stop(&box[i]);
		if (box[i].dir[0])
			clear_dir(box[i].dir, 2);
		box[i].dir[0] = 0;
	}
	n_peers = 0;
}
static void box_init(unsigned i, bool public)
{
	struct box *b = &box[i];
	const char *spec = b->spec;
	char s[8];
	memcpy(s, spec, 8);
	memset(b, 0, sizeof *b);
	memcpy((char *)b->spec, s, 8);
	snprintf(b->dir, sizeof b->dir, "test_device.%ld.%u.%u", (long)getpid(), world_n, i);
	clear_dir(b->dir, 2);
	memcpy(b->cfg.addr, (const uint8_t[6]){ (uint8_t)(0xA0 + i), 1, 2, 3, 4, 5 }, 6);
	b->cfg.no_public_addr = !public;
	btsim_init(&b->sim, &b->cfg, from_box_sim, b);
	btsim_air_join(&air, &b->sim);
	set_asker(b, 1, BH_IO_DISPLAY_YESNO);
}
// A computer, and the classic and the LE device beside it.
static void world(bool public)
{
	world_end();
	world_n++;
	disk_full = disk_keeps = no_pin = bad_dir = false;
	box_crypto = NULL;
	btsim_air_init(&air);
	box_init(0, public);
	box_init(1, true);
	new_peer(false, 0x0C);
	C1->cfg.addr[0] = 0x0C;
	new_peer(true, 0x0E);
	run(200 * MS);
	peer_ready(C1);
	peer_ready(K);
	run(200 * MS);
	daemon_start(A);
	bh_service_asker(A->s, &A->asker);
}

static const int scanner;
// The computer's window is open: it discovers for a while.
static void discover(struct box *b)
{
	CHECK(bh_service_discover(b->s, &scanner, true, true) == 0);
	run(15 * SEC);
}
static void discover_end(struct box *b) { bh_service_undiscover(b->s, &scanner); }
static bool scanning(const struct box *b) { return b->sim.inquiry.running || (b->sim.scan.enabled && b->sim.scan.type == 1); }

static int pair_start(struct box *b, const uint8_t addr[6], struct res *r)
{
	struct bh_device d = dev(b, addr);
	return bh_dev_pair(b->s, &d, &b->asker, on_res, r);
}
static int connect_start(struct box *b, const uint8_t addr[6], struct res *r)
{
	struct bh_device d = dev(b, addr);
	return bh_dev_connect(b->s, &d, on_res, r);
}
static int disconnect_start(struct box *b, const uint8_t addr[6], struct res *r)
{
	struct bh_device d = dev(b, addr);
	return bh_dev_disconnect(b->s, &d, on_res, r);
}
static int remove_start(struct box *b, const uint8_t addr[6], struct res *r)
{
	struct bh_device d = dev(b, addr);
	return bh_dev_remove(b->s, &d, on_res, r);
}
static void trust(struct box *b, const uint8_t addr[6])
{
	struct bh_device d = dev(b, addr);
	CHECK(bh_dev_set(b->s, &d, NULL, 1, -1, NULL, NULL) == 0);
	run(100 * MS);
}
static void pair_ok(struct box *b, const uint8_t addr[6])
{
	struct res r = { 0 };
	CHECK(pair_start(b, addr, &r) == 0);
	UNTIL(r.n, 60 * SEC);
	if (!ok(&r))
		printf("pair: n %d err %d result %d\n", r.n, r.err, r.result);
	CHECK(ok(&r));
	run(3 * SEC);
}
// The keyboard is heard again from now on.
static void appear(struct peer *p)
{
	p->advertise = true;
	advertise(p);
}

// Both devices paired with, nothing connected, not discovering. The keyboard is silent
// until appear(), as the daemon would connect to it at once.
static void bonded_world(void)
{
	world(true);
	discover(A);
	pair_ok(A, C1->addr);
	pair_ok(A, K->addr);
	discover_end(A);
	trust(A, C1->addr);
	trust(A, K->addr);
	struct res r = { 0 }, s = { 0 };
	CHECK(disconnect_start(A, C1->addr, &r) == 0 && disconnect_start(A, K->addr, &s) == 0);
	run(2 * SEC);
	CHECK(ok(&r) && ok(&s));
	stop_advertising(K);
	run(SEC);
	daemon_restart(A); // which forgets that the user disconnected them
}
static bool connected(struct box *b, const uint8_t addr[6]) { return dev(b, addr).connected; }

// ---- the tests ----
static void t_pair(bool le)
{
	world(true);
	struct peer *p = le ? K : C1;
	discover(A);
	CHECK(dev(A, p->addr).le == le && !dev(A, p->addr).bonded);
	CHECK(scanning(A));
	struct res r = { 0 };
	CHECK(pair_start(A, p->addr, &r) == 0);
	CHECK(r.n == 0); // never from inside the call
	// paused while the connection is made and the pairing runs, and resumed after
	UNTIL(A->connects == 1, 5 * SEC);
	CHECK(A->connects == 1 && !scanning(A));
	UNTIL(r.n, 40 * SEC);
	CHECK(ok(&r));
	CHECK(A->connected_while_scanning == 0);
	CHECK(bh_service_adapter(A->s)->discovering);
	run(SEC);
	CHECK(scanning(A));
	CHECK(saved(A, p->addr, le) && bonded_any(p));
	struct bh_device d = dev(A, p->addr);
	CHECK(d.bonded && d.connected);
	CHECK(info(A, p->addr).bonded && info(A, p->addr).connected && !info(A, p->addr).trusted);
	CHECK(!A->asked_keys);
	// outgoing just works asks nothing of the one who started it
	CHECK(A->n_ask == 0);
	// the services were read, and are kept with the record
	run(5 * SEC);
	struct bh_record rec;
	CHECK(on_disk(A, p->addr, le, &rec) && rec.n_uuids >= 1 && dev(A, p->addr).n_uuids == rec.n_uuids);
	CHECK(le ? rec.le && rec.bond.has_ltk : rec.classic && rec.bond.has_link_key);
	discover_end(A);
}

// Pair is done only when it is saved.
static void t_saved_first(void)
{
	world(true);
	discover(A);
	A->hold_disk = true;
	struct res r = { 0 };
	CHECK(pair_start(A, C1->addr, &r) == 0);
	run(30 * SEC);
	CHECK(r.n == 0 && !dev(A, C1->addr).bonded && !info(A, C1->addr).bonded);
	CHECK(bh_service_saving(A->s) == 1);
	// too late to cancel, and no second pairing meanwhile
	struct bh_device d = dev(A, C1->addr);
	struct res again = { 0 };
	CHECK(bh_dev_cancel_pair(A->s, &d) == -EALREADY);
	CHECK(pair_start(A, K->addr, &again) == -EBUSY);
	CHECK(bh_dev_set(A->s, &d, "x", -1, -1, NULL, NULL) == -EBUSY);
	A->hold_disk = false;
	run(100 * MS);
	CHECK(ok(&r) && dev(A, C1->addr).bonded && again.n == 0);
}

// The controller goes while a bond is being written, and another one comes in its place:
// the request is answered all the same, and the new controller can be paired with.
static void t_swapped_while_saving(bool removing)
{
	world(true);
	discover(A);
	A->hold_disk = true;
	struct res r = { 0 }, gone = { 0 };
	CHECK(pair_start(A, C1->addr, &r) == 0);
	run(30 * SEC);
	CHECK(r.n == 0 && bh_service_saving(A->s) == 1);
	A->unplugged = true;
	A->port->cb.gone(A->port->cb.ctx);
	run(SEC);
	struct bh_device d = { 0 };
	memcpy(d.addr, C1->addr, 6);
	if (removing) // it waits for the bond
		CHECK(bh_dev_remove(A->s, &d, on_res, &gone) == 0);
	A->cfg.addr[0] ^= 0x0F;
	A->sim.cfg.addr[0] = A->cfg.addr[0];
	A->unplugged = false;
	UNTIL(A->present, 10 * SEC);
	run(SEC);
	A->hold_disk = false;
	run(SEC);
	CHECK(is(&r, -ENODEV));
	CHECK(!removing || is(&gone, -ENODEV));
	CHECK(!dev(A, C1->addr).bonded); // the bond is the other controller's
	discover_end(A);
	discover(A);
	pair_ok(A, C1->addr);
	discover_end(A);
}

// What the user set holds although the disk did not take it, also when the controller
// was away in between.
static void t_set_outlives_reset(int how)
{
	bonded_world();
	struct bh_device d = dev(A, C1->addr);
	struct res r = { 0 };
	disk_full = how == 0;      // it is never written
	A->hold_disk = how == 1; // or not yet
	CHECK(bh_dev_set(A->s, &d, "Mine", -1, 1, on_res, &r) == 0);
	run(SEC);
	CHECK(how ? r.n == 0 : is(&r, -ENOSPC));
	CHECK(info(A, C1->addr).blocked);
	A->port->cb.lost(A->port->cb.ctx); // reset
	run(5 * SEC);
	A->hold_disk = false;
	run(SEC);
	CHECK(dev(A, C1->addr).bonded && info(A, C1->addr).blocked && !strcmp(info(A, C1->addr).alias, "Mine"));
	CHECK(how ? ok(&r) : is(&r, -ENOSPC));
}

// A device of both radios is paired by LE, and then by classic while its LE services are
// still being read. What that reading finds must not put the record without the link key
// back on the disk.
static void t_browse_while_saving(void)
{
	world(true);
	struct peer *p = new_peer(true, 0x55);
	run(200 * MS);
	p->adv_random = false;
	memcpy(p->adv_addr, p->cfg.addr, 6);
	memcpy(p->addr, p->cfg.addr, 6);
	peer_ready(p);
	discover(A);
	CHECK(!dev(A, p->addr).classic);
	struct res r = { 0 }, c = { 0 };
	CHECK(pair_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 60 * SEC);
	CHECK(ok(&r));
	uint64_t since = now;
	p->deaf_after = 5; // some services are read, and the rest is waited for
	CHECK(bh_link_connectable(&p->links, true, true) == 0);
	UNTIL(dev(A, p->addr).classic, 20 * SEC);
	CHECK(dev(A, p->addr).classic);
	CHECK(pair_start(A, p->addr, &c) == 0);
	A->hold_disk = true;
	UNTIL(bh_service_saving(A->s), 20 * SEC);
	CHECK(bh_service_saving(A->s) == 1 && now - since < BH_ATT_TIMEOUT_NS);
	run(since + BH_ATT_TIMEOUT_NS + 5 * SEC - now);
	CHECK(dev(A, p->addr).n_uuids > 0); // what it had read by then
	peer_off(p);			    // no other reading comes after it
	run(30 * SEC);
	A->hold_disk = false;
	run(5 * SEC);
	CHECK(ok(&c));
	struct bh_record rec;
	CHECK(on_disk(A, p->addr, false, &rec) && rec.bond.has_ltk && rec.bond.has_link_key);
	discover_end(A);
}

static void t_store_fails(bool le)
{
	world(true);
	struct peer *p = le ? K : C1;
	discover(A);
	disk_full = true;
	struct res r = { 0 };
	CHECK(pair_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(is(&r, -ENOSPC) && r.result == BH_PAIR_FAILED);
	run(3 * SEC);
	CHECK(!dev(A, p->addr).bonded && !dev(A, p->addr).connected && !saved(A, p->addr, le));
	CHECK(p->handle == 0); // the link is ended
	// and forgotten in memory: nothing to connect with
	struct res c = { 0 };
	CHECK(connect_start(A, p->addr, &c) == -ENOKEY);

	// an earlier bond stays as it was
	disk_full = false;
	forget_bonds(p);
	pair_ok(A, p->addr);
	struct bh_record before, after;
	CHECK(on_disk(A, p->addr, le, &before));
	struct bh_bond theirs[4];
	memcpy(theirs, p->bonds, sizeof theirs);
	disk_full = true;
	struct res again = { 0 };
	CHECK(pair_start(A, p->addr, &again) == 0);
	UNTIL(again.n, 40 * SEC);
	CHECK(is(&again, -ENOSPC));
	run(3 * SEC);
	CHECK(on_disk(A, p->addr, le, &after) && !memcmp(&before.bond, &after.bond, sizeof before.bond));
	CHECK(dev(A, p->addr).bonded);
	// the device took the new key, so the old one no longer works there; put it back
	disk_full = false;
	memcpy(p->bonds, theirs, sizeof theirs);
	struct res use = { 0 };
	CHECK(connect_start(A, p->addr, &use) == 0);
	UNTIL(use.n, 40 * SEC);
	CHECK(ok(&use));
	discover_end(A);
}

static void t_restart_connect(bool le)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	int asks = A->n_ask, theirs = p->n_ask;
	if (le)
		appear(K);
	struct res r = { 0 };
	CHECK(connect_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(ok(&r));
	CHECK(A->n_ask == asks && p->n_ask == theirs);
	CHECK(connected(A, p->addr) && A->connected_while_scanning == 0);
	// again: it is done already
	struct res twice = { 0 };
	CHECK(connect_start(A, p->addr, &twice) == 0 && twice.n == 0);
	run(100 * MS);
	CHECK(ok(&twice));
	struct res d = { 0 };
	CHECK(disconnect_start(A, p->addr, &d) == 0);
	run(2 * SEC);
	CHECK(ok(&d) && !connected(A, p->addr));
	CHECK(disconnect_start(A, p->addr, &d) == -ENOTCONN);
}

// A bonded device that comes back is connected to, if it is trusted.
static void t_returns(bool le, bool trusted)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	if (!trusted) {
		struct bh_device d = dev(A, p->addr);
		CHECK(bh_dev_set(A->s, &d, NULL, 0, -1, NULL, NULL) == 0);
	}
	if (le) {
		run(20 * SEC);
		CHECK(!connected(A, K->addr));
		appear(K);
	} else {
		struct res r = { 0 };
		CHECK(connect_start(A, C1->addr, &r) == 0);
		UNTIL(r.n, 40 * SEC);
		CHECK(ok(&r));
		run(BH_LINK_STABLE_NS);
		// out of range: the link times out
		btsim_air_cut(&air, &A->sim, &C1->sim);
		UNTIL(!connected(A, C1->addr), 30 * SEC);
		CHECK(!connected(A, C1->addr));
		run(12 * SEC);
		btsim_air_restore(&air, &A->sim, &C1->sim);
	}
	UNTIL(connected(A, p->addr), 90 * SEC);
	CHECK(connected(A, p->addr) == trusted);
	CHECK(A->connected_while_scanning == 0);
	// nothing is looked for once there is nothing to wait for
	if (trusted && le) {
		run(20 * SEC);
		CHECK(!A->sim.scan.enabled);
	}
}

// A classic device that was lost is called; it turns out not to have our key any more, or
// it never answers: either way the calling ends.
static void t_calls_end(bool forgets)
{
	bonded_world();
	struct res r = { 0 };
	CHECK(connect_start(A, C1->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(ok(&r));
	run(BH_LINK_STABLE_NS);
	btsim_air_cut(&air, &A->sim, &C1->sim);
	UNTIL(!connected(A, C1->addr), 30 * SEC);
	CHECK(!connected(A, C1->addr));
	if (forgets) {
		forget_bonds(C1);
		btsim_air_restore(&air, &A->sim, &C1->sim);
	}
	int calls = A->connects;
	run(20 * 60 * SEC);
	CHECK(A->connects - calls >= 1 && A->connects - calls <= (forgets ? 1 : (int)BH_RECONNECT_TRIES));
	calls = A->connects;
	run(5 * 60 * SEC);
	CHECK(A->connects == calls && saved(A, C1->addr, false));
	if (forgets)
		CHECK(A->failed_told == BH_PAIR_NO_KEY_THERE);
}

// A classic device that says goodbye is not called back.
static void t_goodbye(void)
{
	bonded_world();
	struct res r = { 0 };
	CHECK(connect_start(A, C1->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(ok(&r));
	run(BH_LINK_STABLE_NS);
	int calls = A->connects;
	bh_link_disconnect(&C1->links, C1->handle, BH_ST_REMOTE_USER_TERMINATED, now);
	run(5 * 60 * SEC);
	CHECK(!connected(A, C1->addr) && A->connects == calls + 0);
}

static void t_user_disconnect(bool le)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	if (le)
		appear(K);
	struct res r = { 0 };
	CHECK(connect_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(ok(&r));
	struct res d = { 0 };
	CHECK(disconnect_start(A, p->addr, &d) == 0);
	int calls = A->connects;
	run(5 * 60 * SEC);
	CHECK(ok(&d) && !connected(A, p->addr) && A->connects == calls);
	if (!le) { // and its calls are refused
		int downs = C1->n_up;
		CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
		run(3 * SEC);
		CHECK(!connected(A, C1->addr) && C1->n_up == downs);
	}
	struct res again = { 0 };
	CHECK(connect_start(A, p->addr, &again) == 0);
	UNTIL(again.n, 40 * SEC);
	CHECK(ok(&again));
	// and from then on it is called again when it is lost
	run(BH_LINK_STABLE_NS);
	if (le) {
		peer_off(K);
		run(20 * SEC);
		peer_on(K);
	} else {
		btsim_air_cut(&air, &A->sim, &C1->sim);
		UNTIL(!connected(A, C1->addr), 30 * SEC);
		btsim_air_restore(&air, &A->sim, &C1->sim);
	}
	UNTIL(connected(A, p->addr), 90 * SEC);
	CHECK(connected(A, p->addr));
}

// Failing again and again: 1, 2, 4 ... 60 seconds between attempts.
static void t_back_off(bool le)
{
	bonded_world();
	int from = A->connects;
	struct res r = { 0 };
	if (le) {
		// it advertises, takes the link and drops it at once
		K->drop_links = true;
		appear(K);
		run(6 * 60 * SEC);
	} else {
		CHECK(connect_start(A, C1->addr, &r) == 0);
		UNTIL(r.n, 40 * SEC);
		CHECK(ok(&r));
		run(BH_LINK_STABLE_NS);
		from = A->connects;
		peer_off(C1);
		btsim_air_cut(&air, &A->sim, &C1->sim);
		run(15 * 60 * SEC);
	}
	int n = A->connects - from;
	CHECK(n >= 5 && n <= (le ? 16 : (int)BH_RECONNECT_TRIES));
	for (int i = from + 1, wait = 0; i < A->connects && i < 64; i++) {
		wait = !wait ? 1 : wait * 2 > 60 ? 60 : wait * 2;
		uint64_t gap = A->connect_at[i] - A->connect_at[i - 1];
		CHECK(gap >= (uint64_t)wait * SEC);
		if (!le) // the page timeout and the wait, and not much more
			CHECK(gap <= (uint64_t)wait * SEC + 10 * SEC);
	}
	if (!le) { // and it gives up
		CHECK(n == (int)BH_RECONNECT_TRIES);
		run(10 * 60 * SEC);
		CHECK(A->connects - from == n);
		CHECK(!connected(A, C1->addr));
	}
}

// The device has forgotten us.
static void t_forgot(bool le)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	forget_bonds(p);
	struct bh_record before, after;
	CHECK(on_disk(A, p->addr, le, &before));
	int asks = A->n_ask;
	if (le)
		appear(K);
	struct res r = { 0 };
	CHECK(connect_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 60 * SEC);
	CHECK(is(&r, -EKEYREJECTED) && r.result == BH_PAIR_NO_KEY_THERE);
	run(5 * 60 * SEC);
	CHECK(!connected(A, p->addr));
	CHECK(on_disk(A, p->addr, le, &after) && !memcmp(&before.bond, &after.bond, sizeof before.bond));
	CHECK(dev(A, p->addr).bonded && A->n_ask == asks && !bonded_any(p));
	// a person pairs it again
	discover(A);
	pair_ok(A, p->addr);
	CHECK(bonded_any(p) && connected(A, p->addr));
	discover_end(A);
}

// It does not get to pair again quietly by calling us itself.
static void t_forgot_calls(void)
{
	bonded_world();
	forget_bonds(C1);
	struct bh_record before, after;
	CHECK(on_disk(A, C1->addr, false, &before));
	// it calls, and pairs
	int asks = A->n_ask;
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 5 * SEC);
	CHECK(C1->handle);
	bh_ssp_pair(&C1->ssp, C1->handle, BH_IO_NONE, now);
	run(60 * SEC);
	CHECK(!connected(A, C1->addr) && !bonded_any(C1) && A->n_ask == asks);
	CHECK(on_disk(A, C1->addr, false, &after) && !memcmp(&before.bond, &after.bond, sizeof before.bond));
	CHECK(A->n_failed_told >= 1 && A->failed_told == BH_PAIR_NO_KEY_THERE);
	// while we are pairable, a person is asked, and may say no
	CHECK(bh_service_visible(A->s, false, true, 0) == 0);
	A->answer = 2;
	set_asker(A, 2, BH_IO_DISPLAY_YESNO);
	bh_service_asker(A->s, &A->asker);
	run(SEC);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 5 * SEC);
	if (C1->handle)
		bh_ssp_pair(&C1->ssp, C1->handle, BH_IO_NONE, now);
	run(60 * SEC);
	CHECK(A->n_ask > asks && !bonded_any(C1));
	CHECK(on_disk(A, C1->addr, false, &after) && !memcmp(&before.bond, &after.bond, sizeof before.bond));
}

static void t_blocked(bool le)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	if (le)
		appear(K);
	struct res r = { 0 };
	CHECK(connect_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(ok(&r));
	struct bh_device d = dev(A, p->addr);
	struct res set = { 0 };
	CHECK(bh_dev_set(A->s, &d, NULL, -1, 1, on_res, &set) == 0);
	run(5 * SEC);
	CHECK(ok(&set) && !connected(A, p->addr) && p->handle == 0);
	CHECK(info(A, p->addr).blocked && info(A, p->addr).bonded);
	struct res c = { 0 };
	CHECK(connect_start(A, p->addr, &c) == -EPERM);
	CHECK(pair_start(A, p->addr, &c) == -EPERM);
	int calls = A->connects;
	run(10 * SEC);
	CHECK(A->connects == calls);
	if (A->connects != calls)
		return; // called again and again, which takes long to play out
	run(5 * 60 * SEC);
	CHECK(A->connects == calls);
	// kept over a restart, and its calls are refused
	daemon_restart(A);
	run(5 * 60 * SEC);
	CHECK(info(A, p->addr).blocked && !connected(A, p->addr) && A->connects == calls);
	if (!le) {
		CHECK(bh_service_visible(A->s, false, true, 0) == 0);
		int ups = C1->n_up;
		CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
		run(5 * SEC);
		CHECK(C1->n_up == ups && !connected(A, C1->addr));
	}
	// unblocked, it is as before
	d = dev(A, p->addr);
	CHECK(bh_dev_set(A->s, &d, NULL, -1, 0, NULL, NULL) == 0);
	run(SEC);
	struct res again = { 0 };
	CHECK(connect_start(A, p->addr, &again) == 0);
	UNTIL(again.n, 40 * SEC);
	CHECK(ok(&again));
}

// Blocked while nothing is known of it but what discovery heard: kept all the same.
static void t_block_unbonded(void)
{
	world(true);
	discover(A);
	struct bh_device d = dev(A, C1->addr);
	CHECK(bh_dev_set(A->s, &d, "\x01 mine", -1, 1, NULL, NULL) == 0);
	run(SEC);
	struct res r = { 0 };
	CHECK(pair_start(A, C1->addr, &r) == -EPERM);
	discover_end(A);
	daemon_restart(A);
	struct bh_dev_info i = info(A, C1->addr);
	CHECK(i.blocked && !i.bonded && strstr(i.alias, " mine") && !strchr(i.alias, 1));
	// nothing left to keep: the file goes
	d = dev(A, C1->addr);
	CHECK(bh_dev_set(A->s, &d, "", -1, 0, NULL, NULL) == 0);
	run(SEC);
	CHECK(!on_disk(A, C1->addr, false, NULL));
	CHECK(bh_dev_set(A->s, &(struct bh_device){ .addr = { 9, 9 } }, NULL, 1, -1, NULL, NULL) == -ENOENT);
}

static void t_remove(bool le)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	if (le)
		appear(K);
	struct res c = { 0 };
	CHECK(connect_start(A, p->addr, &c) == 0);
	UNTIL(c.n, 40 * SEC);
	CHECK(ok(&c));
	// a store that cannot delete: reported, and the device stays known
	disk_keeps = true;
	struct res r = { 0 };
	CHECK(remove_start(A, p->addr, &r) == 0);
	run(5 * SEC);
	CHECK(is(&r, -EIO) && p->handle == 0 && saved(A, p->addr, le) && dev(A, p->addr).bonded);
	daemon_restart(A);
	CHECK(dev(A, p->addr).bonded);
	disk_keeps = false;
	struct res c2 = { 0 }, r2 = { 0 }, busy = { 0 };
	CHECK(connect_start(A, p->addr, &c2) == 0);
	UNTIL(c2.n, 40 * SEC);
	CHECK(ok(&c2));
	A->hold_disk = true;
	CHECK(remove_start(A, p->addr, &r2) == 0);
	CHECK(remove_start(A, p->addr, &busy) == -EBUSY);
	run(5 * SEC);
	// the link first, then the file
	CHECK(p->handle == 0 && r2.n == 0 && bh_service_saving(A->s) == 1);
	A->hold_disk = false;
	run(SEC);
	CHECK(ok(&r2) && !saved(A, p->addr, le));
	struct bh_device d;
	CHECK(!find(A, p->addr, &d));
	int calls = A->connects;
	run(5 * 60 * SEC);
	CHECK(A->connects == calls);
	daemon_restart(A);
	CHECK(!find(A, p->addr, &d));
}

// Removed, with the controller switched off, while its bond is still being written.
static void t_remove_while_saving(void)
{
	world(true);
	discover(A);
	A->hold_disk = true;
	struct res p = { 0 }, r = { 0 };
	CHECK(pair_start(A, C1->addr, &p) == 0);
	run(30 * SEC);
	CHECK(bh_service_power(A->s, false) == 0);
	run(SEC);
	CHECK(remove_start(A, C1->addr, &r) == 0);
	run(SEC);
	CHECK(r.n == 0);
	A->hold_disk = false;
	run(SEC);
	CHECK(ok(&p) && ok(&r) && !saved(A, C1->addr, false));
}

static void t_visible(void)
{
	world(true);
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(A->sim.scan_enable == 3 && bh_service_adapter(A->s)->discoverable && bh_service_adapter(A->s)->pairable);
	run(178 * SEC);
	CHECK(A->sim.scan_enable == 3);
	run(2 * SEC);
	CHECK(A->sim.scan_enable == 0 && !bh_service_adapter(A->s)->discoverable && !bh_service_adapter(A->s)->pairable);
	// no longer than that, whatever is asked, and shorter if asked
	CHECK(bh_service_visible(A->s, true, false, 3600) == 0);
	run(181 * SEC);
	CHECK(A->sim.scan_enable == 0);
	CHECK(bh_service_visible(A->s, true, false, 5) == 0);
	run(SEC);
	CHECK(A->sim.scan_enable == 3 || A->sim.scan_enable == 1);
	run(6 * SEC);
	CHECK(A->sim.scan_enable == 0);
	// off on request
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(bh_service_visible(A->s, false, false, 0) == 0);
	run(SEC);
	CHECK(A->sim.scan_enable == 0);
	// at power off, and not back with the power
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(bh_service_power(A->s, false) == 0);
	run(SEC);
	CHECK(!bh_service_adapter(A->s)->discoverable && bh_service_visible(A->s, true, true, 0) == -ENETDOWN);
	CHECK(bh_service_power(A->s, true) == 0);
	run(2 * SEC);
	CHECK(A->sim.scan_enable == 0 && !bh_service_adapter(A->s)->discoverable);
	// at a controller reset
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	A->port->cb.lost(A->port->cb.ctx);
	run(5 * SEC);
	CHECK(A->sim.scan_enable == 0 && !bh_service_adapter(A->s)->discoverable && !bh_service_adapter(A->s)->pairable);
	// when the daemon ends
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(A->sim.scan_enable == 3);
	daemon_stop(A);
	CHECK(A->sim.scan_enable == 0);
}

// Connectable only while something classic is bonded or we are pairable.
static void t_connectable(void)
{
	world(true);
	run(SEC);
	CHECK(A->sim.scan_enable == 0);
	discover(A);
	pair_ok(A, K->addr);
	CHECK(A->sim.scan_enable == 0); // an LE bond does not make us answer calls
	pair_ok(A, C1->addr);
	CHECK(A->sim.scan_enable == 2);
	discover_end(A);
	daemon_restart(A);
	CHECK(A->sim.scan_enable == 2);
	struct res r = { 0 };
	CHECK(remove_start(A, C1->addr, &r) == 0);
	run(SEC);
	CHECK(ok(&r) && A->sim.scan_enable == 0);
}

static void t_one_at_a_time(void)
{
	world(true);
	discover(A);
	struct res p = { 0 }, q = { 0 };
	CHECK(pair_start(A, C1->addr, &p) == 0);
	CHECK(pair_start(A, K->addr, &q) == -EBUSY);
	CHECK(pair_start(A, C1->addr, &q) == -EBUSY);
	struct bh_device d = dev(A, C1->addr), e = dev(A, K->addr);
	CHECK(bh_dev_connect(A->s, &d, on_res, &q) == -ENOKEY);
	CHECK(bh_dev_cancel_pair(A->s, &e) == -ENOENT);
	CHECK(bh_dev_pair(A->s, &e, NULL, on_res, &q) == -EINVAL);
	CHECK(bh_dev_answer(A->s, &d, true, 0) == -ENOENT);
	UNTIL(p.n, 40 * SEC);
	CHECK(ok(&p) && q.n == 0);
	discover_end(A);
}

// Cancel at every stage: exactly one result, and the next attempt works.
static void t_cancel(bool le)
{
	struct peer *p;
	for (int stage = 0; stage < 4; stage++) {
		world(true);
		p = le ? K : C1;
		discover(A);
		// the person on the other side does not answer, so a question stays open
		p->mute = stage == 3;
		struct res r = { 0 };
		CHECK(pair_start(A, p->addr, &r) == 0);
		if (stage == 1)
			UNTIL(A->connects, 5 * SEC);
		if (stage == 2) {
			UNTIL(p->handle, 10 * SEC);
			CHECK(p->handle);
		}
		if (stage == 3)
			run(8 * SEC);
		CHECK(r.n == 0);
		struct bh_device d = dev(A, p->addr);
		CHECK(bh_dev_cancel_pair(A->s, &d) == 0);
		CHECK(r.n == 0);
		CHECK(bh_dev_cancel_pair(A->s, &d) == -ENOENT);
		run(40 * SEC);
		CHECK(is(&r, -ECANCELED) && r.result == BH_PAIR_REFUSED_HERE);
		CHECK(!saved(A, p->addr, le) && !connected(A, p->addr) && p->handle == 0);
		CHECK(scanning(A));
		p->mute = false;
		pair_ok(A, p->addr);
	}
}

// The person says no, or nothing at all, or the device goes silent.
static void t_not_answered(bool le)
{
	world(true);
	struct peer *p = le ? K : C1;
	p->cap = BH_IO_DISPLAY_YESNO; // a number to compare
	peer_ready(p);
	discover(A);
	A->answer = 2;
	struct res r = { 0 };
	CHECK(pair_start(A, p->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(is(&r, -EACCES) && r.result == BH_PAIR_REFUSED_HERE && A->asked == BH_ASK_COMPARE);
	run(70 * SEC);
	CHECK(!saved(A, p->addr, le));
	// no answer: within 30 s, and the asker is told
	A->answer = 0;
	int cancels = A->n_cancel;
	struct res s = { 0 };
	CHECK(pair_start(A, p->addr, &s) == 0);
	UNTIL(s.n, 45 * SEC);
	CHECK(s.n == 1 && s.err == -EACCES && s.result == BH_PAIR_TIMEOUT && A->n_cancel > cancels);
	CHECK(!saved(A, p->addr, le));
	run(70 * SEC);
	// the device is switched off half way
	A->answer = 0;
	struct res t = { 0 };
	CHECK(pair_start(A, p->addr, &t) == 0);
	run(5 * SEC);
	btsim_air_cut(&air, &A->sim, &p->sim);
	UNTIL(t.n, 45 * SEC);
	CHECK(t.n == 1 && t.err == -EACCES && (t.result == BH_PAIR_LOST || t.result == BH_PAIR_TIMEOUT));
	CHECK(!saved(A, p->addr, le));
	btsim_air_restore(&air, &A->sim, &p->sim);
	run(70 * SEC);
	A->answer = 1;
	pair_ok(A, p->addr);
}

static void t_power_off_pairing(bool le, int how)
{
	world(true);
	struct peer *p = le ? K : C1;
	discover(A);
	p->mute = true;
	struct res r = { 0 }, c = { 0 };
	CHECK(pair_start(A, p->addr, &r) == 0);
	run(8 * SEC);
	if (how == 0)
		CHECK(bh_service_power(A->s, false) == 0);
	else if (how == 1)
		A->port->cb.lost(A->port->cb.ctx); // the controller is reset
	else if (how == 2) {
		A->unplugged = true;
		A->port->cb.gone(A->port->cb.ctx);
	} else if (how == 3) {
		bh_service_shutdown(A->s);
	} else {
		bh_service_free(A->s);
		A->s = NULL;
		CHECK(r.n == 1 && r.err == -ESHUTDOWN);
		return;
	}
	run(10 * SEC);
	CHECK(r.n == 1 && r.err == (how == 0 ? -ENETDOWN : how == 3 ? -ESHUTDOWN : -ENODEV));
	run(60 * SEC);
	CHECK(r.n == 1 && c.n == 0 && !saved(A, p->addr, le));
	if (how == 3) {
		struct bh_device d = dev(A, p->addr);
		CHECK(bh_dev_pair(A->s, &d, &A->asker, on_res, &c) == -ESHUTDOWN);
		CHECK(A->loop.quit);
		bh_service_free(A->s);
		A->s = NULL;
		return;
	}
	// back again, and all is well
	p->mute = false;
	discover_end(A);
	if (how == 0)
		CHECK(bh_service_power(A->s, true) == 0);
	A->unplugged = false;
	run(5 * SEC);
	discover(A);
	pair_ok(A, p->addr);
}

// The same for the other requests, with a bonded device.
static void t_controller_goes(bool le)
{
	bonded_world();
	struct peer *p = le ? K : C1;
	if (le)
		appear(K);
	struct res c = { 0 };
	CHECK(connect_start(A, p->addr, &c) == 0);
	A->unplugged = true;
	A->port->cb.gone(A->port->cb.ctx);
	run(SEC);
	CHECK(is(&c, -ENODEV) && !bh_service_adapter(A->s));
	struct bh_device d;
	CHECK(!find(A, p->addr, &d));
	run(10 * SEC);
	A->unplugged = false;
	UNTIL(A->present, 10 * SEC);
	run(SEC);
	CHECK(A->present && dev(A, p->addr).bonded); // loaded again
	struct res again = { 0 };
	CHECK(connect_start(A, p->addr, &again) == 0);
	UNTIL(again.n, 40 * SEC);
	CHECK(ok(&again));
	// a reset loses the links, and they are made again
	run(BH_LINK_STABLE_NS);
	A->port->cb.lost(A->port->cb.ctx);
	UNTIL(!connected(A, p->addr), 10 * SEC);
	CHECK(!connected(A, p->addr));
	UNTIL(connected(A, p->addr), 60 * SEC);
	CHECK(connected(A, p->addr));
}

// A user's request goes before what we do by ourselves.
static void t_user_first(void)
{
	bonded_world();
	// the headphones are lost, and being called in vain
	struct res c = { 0 };
	CHECK(connect_start(A, C1->addr, &c) == 0);
	UNTIL(c.n, 40 * SEC);
	CHECK(ok(&c));
	run(BH_LINK_STABLE_NS);
	peer_off(C1);
	btsim_air_cut(&air, &A->sim, &C1->sim);
	UNTIL(A->sim.page.pending, 60 * SEC);
	CHECK(A->sim.page.pending);
	uint64_t asked = now;
	appear(K);
	struct res k = { 0 };
	CHECK(connect_start(A, K->addr, &k) == 0);
	UNTIL(k.n, 30 * SEC);
	CHECK(ok(&k) && k.at - asked < 3 * SEC);
	// and for the same device the attempt under way is taken over
	UNTIL(A->sim.page.pending, 120 * SEC);
	CHECK(A->sim.page.pending);
	int calls = A->connects;
	struct res h = { 0 };
	CHECK(connect_start(A, C1->addr, &h) == 0);
	UNTIL(h.n, 30 * SEC);
	CHECK(is(&h, -EHOSTDOWN) && A->connects == calls);
}

static void t_incoming(void)
{
	world(true);
	// not pairable: a stranger is refused
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	run(15 * SEC);
	CHECK(C1->n_up == 0);
	// pairable with nobody to ask: refused as well
	bh_service_asker(A->s, NULL);
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	run(15 * SEC);
	CHECK(C1->n_up == 0 && A->n_ask == 0);
	// with an asker: let in, the person asked, and saved
	set_asker(A, 2, BH_IO_DISPLAY_YESNO);
	bh_service_asker(A->s, &A->asker);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 10 * SEC);
	CHECK(C1->handle);
	CHECK(bh_ssp_pair(&C1->ssp, C1->handle, BH_IO_NONE, now) == 0);
	run(40 * SEC);
	CHECK(A->n_ask == 1 && A->asked == BH_ASK_ALLOW && !A->asked_keys);
	CHECK(!bonded_any(C1) && !saved(A, C1->addr, false));
	set_asker(A, 1, BH_IO_DISPLAY_YESNO);
	bh_service_asker(A->s, &A->asker);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 10 * SEC);
	CHECK(bh_ssp_pair(&C1->ssp, C1->handle, BH_IO_NONE, now) == 0);
	run(20 * SEC);
	CHECK(bonded_any(C1) && saved(A, C1->addr, false) && dev(A, C1->addr).bonded && connected(A, C1->addr));
}

// A stranger that is let in and never pairs is sent away, and few are let in.
static void t_idle_stranger(void)
{
	world(true);
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 10 * SEC);
	CHECK(C1->handle);
	run(BH_STRANGER_NS - 5 * SEC);
	CHECK(C1->handle);
	run(10 * SEC);
	CHECK(!C1->handle);
	// no more than BH_STRANGERS_MAX at once
	struct peer *s[BH_STRANGERS_MAX + 1] = { C1, new_peer(false, 0x31), K };
	run(200 * MS);
	peer_ready(s[1]);
	K->le = false;
	int in = 0;
	for (unsigned i = 0; i <= BH_STRANGERS_MAX; i++) {
		bh_link_connect(&s[i]->links, BH_CLASSIC, A->cfg.addr, false, now);
		run(3 * SEC);
		in += s[i]->handle != 0;
	}
	CHECK(in == BH_STRANGERS_MAX);
}
// An incoming bonded device must encrypt with its key before it gets anything but SDP.
static void t_never_encrypts(void)
{
	bonded_world();
	C1->deaf_to_keys = true;
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 10 * SEC);
	CHECK(C1->handle);
	CHECK(!connected(A, C1->addr));
	run(BH_PAIR_TIMEOUT_NS + 10 * SEC);
	CHECK(!C1->handle && !connected(A, C1->addr) && dev(A, C1->addr).bonded);
	// one that does is connected, without anyone asked
	C1->deaf_to_keys = false;
	int asks = A->n_ask;
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	run(10 * SEC);
	CHECK(C1->handle && connected(A, C1->addr) && A->n_ask == asks);
}

static void channel_open(void *arg, int ch, uint16_t mtu)
{
	(void)ch, (void)mtu;
	((struct peer *)arg)->n_channel_open++;
}
static void channel_closed(void *arg, int ch, int reason)
{
	struct peer *p = arg;
	(void)ch, (void)reason;
	p->n_channel_refused++;
}
// A channel other than SDP on a link that is not encrypted ends the link.
static void t_channel_unencrypted(void)
{
	static const struct bh_chan_ops ops = { .open = channel_open, .closed = channel_closed };
	world(true);
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 10 * SEC);
	// SDP is answered
	CHECK(bh_l2cap_connect(&C1->l2cap, C1->handle, BH_PSM_SDP, &ops, C1) > 0);
	run(2 * SEC);
	CHECK(C1->n_channel_open == 1 && C1->handle);
	// what is not refused by our own side: an L2CAP request written by hand
	const uint8_t req[12] = { 8, 0, 1, 0, 2, 7, 4, 0, 0x11, 0, 0x70, 0 };
	CHECK(bh_hci_acl_send(&C1->hci, C1->handle, req, sizeof req) == 0);
	run(2 * SEC);
	CHECK(!C1->handle);
}

// A device that takes the link and drops it at once: one result, not call after call.
static void t_dropped_at_once(void)
{
	bonded_world();
	K->drop_links = true;
	int calls = A->connects;
	struct res r = { 0 };
	appear(K);
	CHECK(connect_start(A, K->addr, &r) == 0);
	UNTIL(r.n, 40 * SEC);
	CHECK(r.n == 1 && (r.err == -ECONNRESET || r.err == -EACCES));
	CHECK(A->connects - calls == 1);
}

// A second pairing that a device starts while one runs is refused, and nobody is asked
// about it.
static void t_second_pairing(void)
{
	bonded_world();
	forget_bonds(C1);
	CHECK(bh_service_visible(A->s, false, true, 0) == 0);
	K->mute = true;
	appear(K);
	discover(A);
	struct res r = { 0 };
	CHECK(pair_start(A, K->addr, &r) == 0);
	UNTIL(K->n_ask || K->handle, 10 * SEC);
	run(SEC);
	int asks = A->n_ask;
	CHECK(r.n == 0);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 5 * SEC);
	CHECK(C1->handle);
	bh_ssp_pair(&C1->ssp, C1->handle, BH_IO_NONE, now);
	run(3 * SEC);
	CHECK(A->n_ask == asks && !bonded_any(C1) && r.n == 0);
	UNTIL(r.n, 60 * SEC);
	CHECK(r.n == 1);
	discover_end(A);
}

// We do not advertise. Were we made to, whoever connects by LE is sent away.
static void t_le_incoming(void)
{
	world(true);
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	const uint8_t on = 1, par[15] = { 0x20, 0, 0x30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 };
	CHECK(bh_hci_cmd(&A->s->hci, 0x2006, par, sizeof par, 0x7FFF0000) == 0);
	CHECK(bh_hci_cmd(&A->s->hci, 0x200A, &on, 1, 0x7FFF0000) == 0);
	bh_sv_settle(A->s);
	run(SEC);
	stop_advertising(K);
	run(SEC);
	int ups = K->n_up;
	CHECK(bh_link_connect(&K->links, BH_LE, A->cfg.addr, false, now) == 0);
	run(5 * SEC);
	CHECK(K->n_up == ups + 1 && !K->handle);
}

// A stranger is sent away when we stop being pairable.
static void t_window_ends(void)
{
	world(true);
	CHECK(bh_service_visible(A->s, true, true, 20) == 0);
	run(SEC);
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	UNTIL(C1->handle, 10 * SEC);
	run(10 * SEC);
	CHECK(C1->handle);
	run(15 * SEC);
	CHECK(!C1->handle);
}

static void t_own_address(void)
{
	world(false); // a controller without a public address
	char path[128];
	snprintf(path, sizeof path, "%s/00:00:00:00:00:00/own-address", A->dir);
	run(SEC);
	struct stat st;
	CHECK(stat(path, &st) == 0);
	discover(A);
	pair_ok(A, K->addr);
	uint8_t own[6];
	memcpy(own, A->sim.random_addr, 6);
	discover_end(A);
	trust(A, K->addr);
	struct res d = { 0 };
	CHECK(disconnect_start(A, K->addr, &d) == 0);
	run(SEC);
	// the same address after a restart, and the device comes back to it
	daemon_restart(A);
	UNTIL(connected(A, K->addr), 60 * SEC);
	CHECK(connected(A, K->addr));
	const struct bh_link *l = bh_link_find(&K->links, K->handle);
	CHECK(l && l->random && K->n_up >= 2);
	CHECK(A->connected_while_scanning == 0);
}

// It cannot be stored: no LE bonds, as they would be lost with the next start.
static void t_own_address_unstored(void)
{
	disk_full = true;
	world_end();
	world_n++;
	btsim_air_init(&air);
	box_init(0, false);
	new_peer(false, 0x0C);
	new_peer(true, 0x0E);
	run(200 * MS);
	peer_ready(C1);
	peer_ready(K);
	daemon_start(A);
	disk_full = false;
	discover(A);
	struct res r = { 0 };
	CHECK(pair_start(A, K->addr, &r) == -EADDRNOTAVAIL);
	CHECK(bh_service_adapter(A->s)->discovering && named(A, "Keys") == 1);
	discover_end(A);
}

static void t_limits(void)
{
	world(true);
	daemon_stop(A);
	struct bh_record r = { .le = true, .bond = { .has_ltk = true, .random = true } };
	for (unsigned i = 0; i < BH_BONDS_MAX; i++) {
		memcpy(r.bond.addr, (const uint8_t[6]){ (uint8_t)i, 9, 9, 9, 9, 0xC9 }, 6);
		memset(r.bond.ltk, (int)i + 1, 16);
		write_record(A, &r);
	}
	daemon_start(A);
	bh_service_asker(A->s, &A->asker);
	discover(A);
	struct res p = { 0 };
	CHECK(pair_start(A, C1->addr, &p) == -ENOSPC);
	struct bh_device d = dev(A, C1->addr);
	CHECK(bh_dev_set(A->s, &d, NULL, -1, 1, NULL, NULL) == -ENOSPC);
	// nor can a stranger pair
	CHECK(bh_service_visible(A->s, true, true, 0) == 0);
	run(SEC);
	int ups = C1->n_up;
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	run(15 * SEC);
	CHECK(C1->n_up == ups);
	// one removed, and there is room
	struct res gone = { 0 };
	CHECK(remove_start(A, r.bond.addr, &gone) == 0);
	run(SEC);
	CHECK(ok(&gone));
	pair_ok(A, C1->addr);
	discover_end(A);
}

// Bonds belong to the controller they were made with.
static void t_other_controller(void)
{
	bonded_world();
	daemon_stop(A);
	A->cfg.addr[0] ^= 0x0F;
	A->sim.cfg.addr[0] = A->cfg.addr[0];
	daemon_start(A);
	struct bh_device d;
	CHECK(!find(A, C1->addr, &d) && !find(A, K->addr, &d));
	daemon_stop(A);
	A->cfg.addr[0] ^= 0x0F;
	A->sim.cfg.addr[0] = A->cfg.addr[0];
	daemon_start(A);
	CHECK(dev(A, C1->addr).bonded && dev(A, K->addr).bonded);
}

static void t_bad_directory(void)
{
	world(true);
	daemon_stop(A);
	bad_dir = true;
	daemon_start(A);
	bh_service_asker(A->s, &A->asker);
	discover(A);
	CHECK(named(A, "Keys") == 1 && named(A, "Speaker") == 1);
	struct res r = { 0 };
	CHECK(pair_start(A, C1->addr, &r) == -EROFS);
	CHECK(bh_service_visible(A->s, true, true, 0) == -EROFS);
	CHECK(bh_service_visible(A->s, true, false, 0) == 0);
	run(SEC);
	int ups = C1->n_up;
	CHECK(bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now) == 0);
	run(15 * SEC);
	CHECK(C1->n_up == ups);
	struct bh_device d = dev(A, C1->addr);
	struct res set = { 0 };
	CHECK(bh_dev_set(A->s, &d, NULL, -1, 1, on_res, &set) == 0);
	run(SEC);
	CHECK(is(&set, -EROFS) && info(A, C1->addr).blocked);
	discover_end(A);
}

// The legacy PIN, and the switch that refuses it.
static void t_pin(void)
{
	for (int off = 0; off < 2; off++) {
		world(true);
		daemon_stop(A);
		no_pin = off;
		daemon_start(A);
		bh_service_asker(A->s, &A->asker);
		C1->sim.cfg.no_ssp = true; // a device older than Bluetooth 2.1
		C1->old = true;
		peer_off(C1);
		peer_on(C1);
		discover(A);
		struct res r = { 0 };
		CHECK(pair_start(A, C1->addr, &r) == 0);
		UNTIL(r.n, 60 * SEC);
		if (off) {
			CHECK(is(&r, -EACCES) && r.result == BH_PAIR_PIN_OFF && A->n_ask == 0);
		} else {
			CHECK(ok(&r) && A->asked == BH_ASK_TYPE_PIN && !info(A, C1->addr).authenticated);
		}
		discover_end(A);
	}
}

// ---- private addresses ----
// The address made from this IRK and these 22 bits (Vol 6 Part B 1.3.2.2).
static void private_done(struct bh_crypto_req *r, bool ok_)
{
	(void)r;
	CHECK(ok_);
}
static void private_address(uint8_t out[6], const uint8_t irk[16], uint32_t prand)
{
	uint8_t a[6] = { 0, 0, 0, (uint8_t)prand, (uint8_t)(prand >> 8), (uint8_t)(((prand >> 16) & 0x3F) | 0x40) };
	struct bh_crypto_req r = { .done = private_done };
	CHECK(bh_rpa_prepare(&r, irk, a));
	bh_crypto_openssl()->submit(NULL, &r); // answers at once
	a[0] = r.out[15];
	a[1] = r.out[14];
	a[2] = r.out[13];
	CHECK(bh_rpa_matched(&r, a));
	memcpy(out, a, 6);
}
// Give the bond on disk an IRK, as pairing with a device that has one would.
static void give_irk(struct box *b, const uint8_t addr[6], uint8_t fill)
{
	struct bh_record r;
	CHECK(on_disk(b, addr, true, &r));
	r.bond.has_irk = true;
	memset(r.bond.irk, fill, 16);
	write_record(b, &r);
}
static void go_private(struct peer *p, uint8_t fill, uint32_t prand)
{
	uint8_t irk[16];
	memset(irk, fill, 16);
	private_address(p->adv_addr, irk, prand);
	appear(p);
}
static void private_world(void)
{
	bonded_world();
	daemon_stop(A);
	give_irk(A, K->addr, 0x5A);
	daemon_start(A);
	bh_service_asker(A->s, &A->asker);
}
static unsigned n_listed;
static void count_one(void *ctx, const struct bh_device *d)
{
	(void)ctx;
	n_listed += d->le;
}
static unsigned le_entries(struct box *b)
{
	n_listed = 0;
	bh_service_each(b->s, count_one, NULL);
	return n_listed;
}

static void t_private(void)
{
	private_world();
	go_private(K, 0x5A, 0x111111);
	UNTIL(connected(A, K->addr), 60 * SEC);
	CHECK(connected(A, K->addr));
	CHECK(A->connected_while_scanning == 0);
	// one device, under its identity
	discover(A);
	CHECK(le_entries(A) == 1 && named(A, "Keys") == 1);
	// it changes its address, and is still the same one
	struct res d = { 0 };
	CHECK(disconnect_start(A, K->addr, &d) == 0);
	run(SEC);
	go_private(K, 0x5A, 0x222222);
	run(3 * SEC);
	go_private(K, 0x5A, 0x333333);
	run(3 * SEC);
	CHECK(le_entries(A) == 1);
	// the user's connect finds it under whatever it calls itself now
	struct res c = { 0 };
	CHECK(connect_start(A, K->addr, &c) == 0);
	UNTIL(c.n, 40 * SEC);
	CHECK(ok(&c) && connected(A, K->addr) && le_entries(A) == 1);
	discover_end(A);
	// and without discovery, the request looks for it by itself
	struct res d2 = { 0 }, c2 = { 0 };
	CHECK(disconnect_start(A, K->addr, &d2) == 0);
	run(SEC);
	go_private(K, 0x5A, 0x123456);
	run(SEC);
	CHECK(connect_start(A, K->addr, &c2) == 0);
	UNTIL(c2.n, 40 * SEC);
	CHECK(ok(&c2) && !bh_service_adapter(A->s)->discovering);
	// one that is not there
	CHECK(disconnect_start(A, K->addr, &d2) == 0);
	stop_advertising(K);
	run(10 * SEC);
	struct res c3 = { 0 };
	CHECK(connect_start(A, K->addr, &c3) == 0);
	run(BH_HEAR_WAIT_NS + 2 * SEC);
	CHECK(is(&c3, -EHOSTDOWN));
}

// Pairing with a device under a private address that then says who it is: it is kept
// under its identity. An identity key of zeroes is none.
static void t_identity(uint8_t fill)
{
	world(true);
	K->gives_irk = fill;
	uint8_t irk[16];
	memset(irk, fill == 1 ? 0x5A : fill, 16);
	uint8_t private[6];
	private_address(private, irk, 0x0ABCDE);
	memcpy(K->adv_addr, private, 6);
	appear(K);
	discover(A);
	CHECK(!dev(A, private).bonded && le_entries(A) == 1);
	struct res r = { 0 };
	CHECK(pair_start(A, private, &r) == 0);
	UNTIL(r.n, 60 * SEC);
	CHECK(ok(&r));
	run(3 * SEC);
	struct bh_record rec;
	CHECK(on_disk(A, K->addr, true, &rec) && rec.bond.has_irk == (fill != 1));
	CHECK(!saved(A, private, true));
	// the front ends are told which device the other has become
	CHECK(A->n_identified == 1 && !memcmp(A->was, private, 6) && !memcmp(A->now_is, K->addr, 6));
	struct bh_device gone;
	CHECK(!find(A, private, &gone) && dev(A, K->addr).bonded && connected(A, K->addr));
	discover_end(A);
}

// A device we do not know that, pairing, says it is one we are bonded with: it does not get
// that one's place, whatever the person answered to the question about an unknown device.
static void t_takeover(bool classic_one)
{
	bonded_world();
	const uint8_t *victim = classic_one ? C1->addr : K->addr;
	struct bh_record before, after;
	CHECK(on_disk(A, victim, !classic_one, &before));
	struct peer *s = new_peer(true, 0x44);
	s->gives_irk = 0x77;
	s->claims = victim;
	s->claims_random = !classic_one;
	uint8_t irk[16], private[6];
	memset(irk, 0x77, 16);
	private_address(private, irk, 0x0ABCDE);
	memcpy(s->adv_addr, private, 6);
	run(200 * MS);
	peer_ready(s);
	appear(s);
	discover(A);
	struct res r = { 0 };
	CHECK(pair_start(A, private, &r) == 0);
	UNTIL(r.n, 60 * SEC);
	CHECK(is(&r, -EEXIST));
	run(3 * SEC);
	CHECK(on_disk(A, victim, !classic_one, &after) && !memcmp(&before.bond, &after.bond, sizeof before.bond));
	CHECK(!saved(A, private, true) && !connected(A, private) && !connected(A, victim));
	discover_end(A);
}

// Nor does a bonded device become another one by saying so while it is paired afresh: its
// bond stays as and where it is.
static void t_renamed(void)
{
	bonded_world();
	struct bh_record before, after;
	CHECK(on_disk(A, K->addr, true, &before));
	static const uint8_t other[6] = { 0x09, 0x08, 0x07, 0x06, 0x05, 0xC4 };
	K->gives_irk = 0x77;
	K->claims = other;
	K->claims_random = true;
	appear(K);
	discover(A);
	struct res r = { 0 };
	CHECK(pair_start(A, K->addr, &r) == 0);
	UNTIL(r.n, 60 * SEC);
	CHECK(is(&r, -EEXIST));
	run(3 * SEC);
	CHECK(on_disk(A, K->addr, true, &after) && !memcmp(&before.bond, &after.bond, sizeof before.bond));
	CHECK(!saved(A, other, true) && dev(A, K->addr).bonded);
	discover_end(A);
}

// A stranger that replays an old address of a bonded device gets a link and no more, and
// nothing is forgotten for it.
static void t_replay(void)
{
	private_world();
	struct bh_record before, after;
	CHECK(on_disk(A, K->addr, true, &before));
	peer_off(K);
	struct peer *s = new_peer(true, 0x44);
	run(200 * MS);
	peer_ready(s);
	uint8_t irk[16];
	memset(irk, 0x5A, 16);
	private_address(s->adv_addr, irk, 0x777777);
	advertise(s);
	int calls = A->connects;
	run(5 * 60 * SEC);
	CHECK(s->n_up >= 1 && !connected(A, K->addr) && !bonded_any(s));
	CHECK(A->connects - calls <= 16); // and backs off
	CHECK(on_disk(A, K->addr, true, &after) && !memcmp(&before, &after, sizeof before));
	CHECK(dev(A, K->addr).bonded);
	// the real one still gets in
	stop_advertising(s);
	peer_on(K);
	go_private(K, 0x5A, 0x888888);
	UNTIL(connected(A, K->addr), 150 * SEC);
	CHECK(connected(A, K->addr));
}

// Two bonds with one IRK (a device reset to a new identity, say): the one whose key fits
// is found in the end. And one with none is never a match.
static void t_same_irk(void)
{
	private_world();
	struct bh_record r;
	CHECK(on_disk(A, K->addr, true, &r));
	daemon_stop(A);
	struct bh_record other = r;
	uint8_t old[6] = { 0x01, 9, 9, 9, 9, 0xC9 };
	memcpy(other.bond.addr, old, 6);
	memset(other.bond.ltk, 0x77, 16);
	write_record(A, &other);
	daemon_start(A);
	go_private(K, 0x5A, 0x424242);
	UNTIL(connected(A, K->addr), 10 * 60 * SEC);
	CHECK(connected(A, K->addr) && !connected(A, old) && dev(A, old).bonded);
}

static void t_negative_cache(void)
{
	private_world();
	peer_off(K);
	struct peer *s = new_peer(true, 0x44);
	run(200 * MS);
	peer_ready(s);
	go_private(s, 0x33, 0x010101); // another's IRK
	int calls = A->connects;
	discover(A);
	// shown as the stranger it is, under its own address
	CHECK(le_entries(A) == 2 && A->connects == calls);
	struct bh_device d;
	CHECK(find(A, s->adv_addr, &d) && !d.bonded);
	discover_end(A);
}

// Cryptography that answers later: the same, only later.
static struct bh_crypto_req *held[64];
static unsigned n_held;
static void later_submit(void *ctx, struct bh_crypto_req *r)
{
	(void)ctx;
	r->busy = true;
	CHECK(n_held < 64);
	held[n_held++] = r;
}
static void answer_crypto(void)
{
	while (n_held) {
		struct bh_crypto_req *r = held[0];
		memmove(held, held + 1, --n_held * sizeof held[0]);
		r->busy = false;
		CHECK(r->done && r->arg); // the request is the caller's until it is answered
		if (r->done)
			bh_crypto_openssl()->submit(NULL, r);
	}
}
static const struct bh_crypto later = { NULL, later_submit };
static void run_slowly(uint64_t ns)
{
	uint64_t end = now + ns;
	while (now < end) {
		run(50 * MS);
		answer_crypto();
	}
}
static void t_crypto_later(void)
{
	private_world();
	daemon_stop(A);
	box_crypto = &later;
	daemon_start(A);
	bh_service_asker(A->s, &A->asker);
	go_private(K, 0x5A, 0x515151);
	run_slowly(60 * SEC);
	CHECK(connected(A, K->addr) && le_entries(A) == 1);
	struct res d = { 0 };
	CHECK(disconnect_start(A, K->addr, &d) == 0);
	run_slowly(2 * SEC);
	// it changes its address again and again while the cryptography does not answer:
	// only so many lookups are begun
	for (uint32_t i = 0; i < 2 * BH_RPA_LOOKUPS; i++) {
		go_private(K, 0x33, 0x200000 + i);
		CHECK(bh_service_discover(A->s, &scanner, false, true) == 0);
		run(SEC);
		discover_end(A); // and anew, so that the controller reports it again
		run(SEC);
	}
	CHECK(n_held == BH_RPA_LOOKUPS);
	answer_crypto();
	run_slowly(2 * SEC);
	// another controller is plugged in while lookups are out, and they are answered then
	for (uint32_t i = 0; i < 2; i++) {
		go_private(K, 0x33, 0x300000 + i);
		CHECK(bh_service_discover(A->s, &scanner, false, true) == 0);
		run(SEC);
		discover_end(A);
		run(SEC);
	}
	CHECK(n_held);
	A->unplugged = true;
	A->port->cb.gone(A->port->cb.ctx);
	run(SEC);
	A->sim.cfg.addr[0] ^= 0x0F;
	A->unplugged = false;
	UNTIL(A->present, 10 * SEC);
	answer_crypto();
	run_slowly(2 * SEC);
	A->sim.cfg.addr[0] ^= 0x0F;
	box_crypto = NULL;
	daemon_restart(A);
	box_crypto = &later;
	daemon_restart(A);
	struct res r = { 0 };
	CHECK(remove_start(A, K->addr, &r) == 0);
	run_slowly(5 * SEC);
	CHECK(ok(&r));
	box_crypto = NULL;
	daemon_restart(A);
}

// The name over GATT is kept from a device without a bond while we are not discoverable.
static void browsed(void *arg, int err, const struct bh_services *s)
{
	struct peer *p = arg;
	(void)err;
	p->browsed = *s;
	p->n_browsed++;
}
static void t_gatt_name(void)
{
	world(true);
	K->mute = true; // the pairing stays open
	discover(A);
	struct res r = { 0 };
	CHECK(pair_start(A, K->addr, &r) == 0);
	UNTIL(K->handle, 10 * SEC);
	run(SEC);
	CHECK(K->handle);
	CHECK(bh_gatt_browse(&K->att, K->handle, browsed, K, now) == 0);
	run(3 * SEC);
	CHECK(K->n_browsed == 1 && !K->browsed.name[0] && K->browsed.n_uuids >= 1);
	CHECK(bh_service_visible(A->s, true, false, 0) == 0);
	CHECK(bh_gatt_browse(&K->att, K->handle, browsed, K, now) == 0);
	run(3 * SEC);
	CHECK(K->n_browsed == 2 && K->browsed.name[0]);
	CHECK(bh_service_visible(A->s, false, false, 0) == 0);
	struct bh_device d = dev(A, K->addr);
	bh_dev_cancel_pair(A->s, &d);
	run(5 * SEC);
	K->mute = false;
	pair_ok(A, K->addr);
	// bonded: it may
	CHECK(bh_gatt_browse(&K->att, K->handle, browsed, K, now) == 0);
	run(3 * SEC);
	CHECK(K->n_browsed == 3 && K->browsed.name[0]);
	discover_end(A);
}

// The daemon ends with a link, a pairing and a save under way.
static void t_shutdown_busy(void)
{
	world(true);
	discover(A);
	pair_ok(A, K->addr);
	struct bh_device k = dev(A, K->addr);
	CHECK(bh_dev_set(A->s, &k, "mine", 1, -1, NULL, NULL) == 0);
	A->hold_disk = true;
	struct res p = { 0 }, s = { 0 };
	CHECK(pair_start(A, C1->addr, &p) == 0);
	run(30 * SEC);
	CHECK(bh_dev_set(A->s, &k, "theirs", -1, -1, on_res, &s) == 0);
	CHECK(bh_service_saving(A->s) >= 2 && p.n == 0 && s.n == 0);
	bh_service_shutdown(A->s);
	A->hold_disk = false;
	uint64_t from = now;
	UNTIL(A->loop.quit, 10 * SEC);
	CHECK(A->loop.quit && now - from < 3 * SEC);
	CHECK(ok(&p) && ok(&s));
	CHECK(A->sim.scan_enable == 0 && !A->sim.conn[0].used && !A->sim.conn[1].used);
	bh_service_free(A->s);
	A->s = NULL;
	CHECK(p.n == 1 && s.n == 1);
	struct bh_record rec;
	CHECK(saved(A, C1->addr, false) && on_disk(A, K->addr, true, &rec) && !strcmp(rec.alias, "theirs"));

	// a disk that never answers while the loop runs: freed, and every result comes
	world(true);
	discover(A);
	A->hold_disk = true;
	struct res q = { 0 };
	CHECK(pair_start(A, C1->addr, &q) == 0);
	run(30 * SEC);
	bh_service_shutdown(A->s);
	UNTIL(A->loop.quit, 10 * SEC);
	CHECK(A->loop.quit && q.n == 0);
	bh_service_free(A->s);
	A->s = NULL;
	CHECK(ok(&q));
}

// A result may ask for more; so may ask().
static struct res chained;
static void then_connect(void *arg, int err, enum bh_pair_result result)
{
	on_res(arg, err, result);
	struct res *r = &chained;
	CHECK(connect_start(A, C1->addr, r) == 0);
	CHECK(r->n == 0);
}
static void t_chain(void)
{
	world(true);
	discover(A);
	struct res r = { 0 };
	struct bh_device d = dev(A, C1->addr);
	memset(&chained, 0, sizeof chained);
	CHECK(bh_dev_pair(A->s, &d, &A->asker, then_connect, &r) == 0);
	UNTIL(chained.n, 40 * SEC);
	CHECK(ok(&r) && ok(&chained));
	discover_end(A);
}

// With an argument, every test is named as it runs.
static bool verbose;
static int le_now;
#define T(call)                                                                                                      \
	do {                                                                                                         \
		if (verbose)                                                                                         \
			printf("== %s  le=%d\n", #call, le_now);                                                     \
		call;                                                                                                \
	} while (0)

// ---- everything in any order ----
// Two computers, headphones and a keyboard, and whatever may happen to them, at random.
// A seed fixes the whole order; a failure names it. "test_device v SEED N" runs N orders
// from SEED.
#ifndef BH_TEST_ORDERS
#define BH_TEST_ORDERS 40
#endif
static uint64_t rnd_state;
static unsigned rnd(unsigned n)
{
	rnd_state ^= rnd_state << 13;
	rnd_state ^= rnd_state >> 7;
	rnd_state ^= rnd_state << 17;
	return (unsigned)(rnd_state % n);
}
#define REQUESTS 128
static struct res asked_for[REQUESTS];
static bool is_pair[REQUESTS];
static unsigned n_asked;

static struct bh_device listed[32];
static unsigned n_listed_all;
static void list_one(void *ctx, const struct bh_device *d)
{
	(void)ctx;
	if (n_listed_all < 32)
		listed[n_listed_all++] = *d;
}
static void list(struct box *b)
{
	n_listed_all = 0;
	bh_service_each(b->s, list_one, NULL);
}

static void request(struct box *b)
{
	list(b);
	if (!n_listed_all || n_asked >= REQUESTS)
		return;
	struct bh_device d = listed[rnd(n_listed_all)];
	struct res *r = &asked_for[n_asked];
	*r = (struct res){ 0 };
	int rc = 0;
	bool pair = false;
	switch (rnd(9)) {
	case 0:
	case 1:
		pair = true;
		rc = bh_dev_pair(b->s, &d, &b->asker, on_res, r);
		break;
	case 2: rc = bh_dev_connect(b->s, &d, on_res, r); break;
	case 3: rc = bh_dev_disconnect(b->s, &d, on_res, r); break;
	case 4: rc = bh_dev_remove(b->s, &d, on_res, r); break;
	case 5: rc = bh_dev_set(b->s, &d, rnd(2) ? "a name" : NULL, (int)rnd(3) - 1, rnd(4) ? 0 : 1, on_res, r); break;
	case 6: bh_dev_cancel_pair(b->s, &d); return;
	case 7: bh_dev_set(b->s, &d, NULL, 1, 0, NULL, NULL); return;
	default: bh_dev_answer(b->s, &d, rnd(2), rnd(1000000)); return;
	}
	CHECK(r->n == 0);
	if (!rc) {
		is_pair[n_asked] = pair;
		n_asked++;
	}
}

static void happen(unsigned *powered_off)
{
	struct box *b = rnd(5) ? A : Z;
	struct peer *p = rnd(2) ? C1 : K;
	switch (rnd(24)) {
	case 0:
	case 1:
	case 2:
	case 3:
	case 4:
	case 5:
		if (b->s)
			request(b);
		break;
	case 6: bh_service_discover(b->s, &scanner, true, true); break;
	case 7: bh_service_undiscover(b->s, &scanner); break;
	case 8: bh_service_visible(b->s, rnd(2), rnd(3), rnd(40)); break;
	case 9:
		bh_service_power(b->s, *powered_off & (b == A ? 1 : 2));
		*powered_off ^= b == A ? 1 : 2;
		break;
	case 10:
		if (b->port)
			b->port->cb.lost(b->port->cb.ctx);
		break;
	case 11:
		b->unplugged = !b->unplugged;
		if (b->unplugged && b->port)
			b->port->cb.gone(b->port->cb.ctx);
		break;
	case 12: disk_full = !disk_full; break;
	case 13: disk_keeps = !disk_keeps; break;
	case 14: b->hold_disk = !b->hold_disk; break;
	case 15:
		if (p->hci.state == BH_HCI_DOWN) {
			peer_on(p);
		} else {
			peer_off(p);
		}
		break;
	case 16:
		if (rnd(2))
			btsim_air_cut(&air, &A->sim, &p->sim);
		else
			btsim_air_restore(&air, &A->sim, &p->sim);
		break;
	case 17: forget_bonds(p); break;
	case 18:
		p->mute = !rnd(3);
		p->refuse = !rnd(4);
		p->drop_links = !rnd(6);
		p->cap = rnd(2) ? BH_IO_NONE : BH_IO_DISPLAY_YESNO;
		if (p->hci.state == BH_HCI_READY)
			peer_ready(p);
		break;
	case 19: b->answer = (int)rnd(3); break;
	case 20: // the device calls, and may ask to pair
		if (C1->hci.state == BH_HCI_READY && !C1->handle)
			bh_link_connect(&C1->links, BH_CLASSIC, A->cfg.addr, false, now);
		else if (C1->handle && rnd(2))
			bh_ssp_pair(&C1->ssp, C1->handle, C1->cap, now);
		break;
	case 21: // and may ask for a channel, encrypted or not
		if (C1->hci.state == BH_HCI_READY && C1->handle) {
			const uint8_t req[12] = { 8, 0, 1, 0, 2, 7, 4, 0, 0x11, 0, 0x70, 0 };
			const struct bh_link *l = bh_link_find(&C1->links, C1->handle);
			struct box *to = l && !memcmp(l->addr, Z->cfg.addr, 6) ? Z : A;
			// (not over a link that only one end still believes in, nor out of range)
			bool both = false;
			for (unsigned i = 0; i < BTSIM_MAX_CONN; i++) {
				const struct btsim_link *s = to->sim.conn[i].used ? to->sim.conn[i].link : NULL;
				both |= s && (s->end[0] == &C1->sim || s->end[1] == &C1->sim);
			}
			bool plain = l && !l->encrypted && both && !air.cut[to->sim.air_index][C1->sim.air_index] &&
				     !to->unplugged && bh_service_adapter(to->s) && bh_service_adapter(to->s)->powered;
			bh_hci_acl_send(&C1->hci, C1->handle, req, sizeof req);
			if (plain) { // it gets no channel: the link is ended, unless encrypted first
				run(3 * SEC);
				l = C1->handle ? bh_link_find(&C1->links, C1->handle) : NULL;
				CHECK(!l || l->encrypted);
			}
		}
		break;
	case 22:
		if (!rnd(3)) {
			b->unplugged = false;
			daemon_restart(b);
			*powered_off &= b == A ? ~1u : ~2u;
		}
		break;
	default: run(rnd(100) * SEC); break;
	}
}

static void invariants(unsigned *powered_off)
{
	(void)powered_off;
	unsigned pairs = 0;
	for (unsigned i = 0; i < n_asked; i++) {
		CHECK(asked_for[i].n <= 1);
		pairs += is_pair[i] && !asked_for[i].n;
	}
	CHECK(pairs <= 2); // one for each computer
	for (unsigned i = 0; i < 2; i++) {
		struct box *b = &box[i];
		CHECK(b->connected_while_scanning == 0);
		if (b->hold_disk || !bh_service_adapter(b->s))
			continue;
		// nothing is called bonded that is not on disk
		list(b);
		unsigned connected_n = 0, encrypted_n = 0;
		for (unsigned k = 0; k < n_listed_all; k++) {
			const struct bh_device *d = &listed[k];
			struct bh_dev_info inf;
			CHECK(bh_dev_info(b->s, d, &inf) == 0);
			if (inf.bonded)
				CHECK(saved(b, d->addr, d->random));
			connected_n += inf.connected;
		}
		for (unsigned k = 0; k < BTSIM_MAX_CONN; k++)
			encrypted_n += b->sim.conn[k].used && b->sim.conn[k].link && b->sim.conn[k].link->encrypted;
		// connected means encrypted (the other end's news may still be on the way)
		CHECK(connected_n <= encrypted_n || b->q.head != b->q.tail || b->sim.in_n);
	}
}

// With nothing asked for any more, discovery is not left paused.
static void quiet_down(void)
{
	disk_full = disk_keeps = false;
	A->hold_disk = Z->hold_disk = false;
	run(150 * SEC);
	for (unsigned i = 0; i < 2; i++) {
		struct box *b = &box[i];
		if (bh_service_adapter(b->s) && bh_service_adapter(b->s)->powered)
			UNTIL(!b->s->disc.paused, 150 * SEC);
		CHECK(!bh_service_adapter(b->s) || !bh_service_adapter(b->s)->powered || !b->s->disc.paused);
		CHECK(bh_service_saving(b->s) == 0);
	}
	for (unsigned i = 0; i < n_asked; i++)
		CHECK(asked_for[i].n == 1);
}

static void t_any_order(uint64_t seed, unsigned orders)
{
	for (unsigned o = 0; o < orders; o++) {
		int before = fails;
		rnd_state = (seed + o) * UINT64_C(0x9E3779B97F4A7C15) | 1;
		world(rnd(4) != 0);
		daemon_start(Z);
		set_asker(Z, 1, BH_IO_DISPLAY_YESNO);
		bh_service_asker(Z->s, &Z->asker);
		appear(K);
		bh_service_visible(Z->s, true, true, 0);
		discover(A);
		n_asked = 0;
		unsigned off = 0;
		for (unsigned step_n = 0; step_n < 40 && fails == before; step_n++) {
			happen(&off);
			if (rnd(3))
				run(rnd(3000) * MS);
			else
				run(rnd(20) * MS);
			invariants(&off);
		}
		quiet_down();
		invariants(&off);
		// and then all is well: pair, restart, connect
		for (unsigned i = 0; i < 2; i++) {
			box[i].unplugged = false;
			if (off & (1u << i))
				bh_service_power(box[i].s, true);
		}
		btsim_air_restore(&air, &A->sim, &C1->sim);
		btsim_air_restore(&air, &A->sim, &K->sim);
		daemon_restart(A);
		peer_off(C1);
		forget_bonds(C1);
		C1->mute = C1->refuse = C1->drop_links = false;
		peer_on(C1);
		set_asker(A, 1, BH_IO_DISPLAY_YESNO);
		bh_service_asker(A->s, &A->asker);
		run(30 * SEC);
		// (a controller without a public address has LE only)
		struct peer *t = A->cfg.no_public_addr ? K : C1;
		if (t == K) {
			peer_off(K);
			forget_bonds(K);
			K->mute = K->refuse = K->drop_links = false;
			K->cap = BH_IO_NONE;
			K->advertise = true;
			peer_on(K);
		}
		bh_service_discover(A->s, &scanner, true, true);
		run(15 * SEC);
		struct bh_device d;
		if (find(A, t->addr, &d)) {
			bh_dev_set(A->s, &d, NULL, -1, 0, NULL, NULL);
			bh_dev_remove(A->s, &d, NULL, NULL);
			run(20 * SEC);
		}
		CHECK(find(A, t->addr, &d));
		pair_ok(A, t->addr);
		daemon_restart(A);
		run(30 * SEC); // the other end notices that the link is gone
		struct res r = { 0 };
		CHECK(connect_start(A, t->addr, &r) == 0);
		UNTIL(r.n, 60 * SEC);
		if (!ok(&r))
			printf("connect: n %d err %d result %d\n", r.n, r.err, r.result);
		CHECK(ok(&r));
		world_end();
		for (unsigned i = 0; i < n_asked; i++)
			CHECK(asked_for[i].n == 1);
		if (fails != before) {
			printf("t_any_order: seed %llu failed\n", (unsigned long long)(seed + o));
			break;
		}
	}
}

int main(int argc, char **argv)
{
	verbose = argc > 1;
	disk = bh_store_posix;
	disk.write_fd = t_write;
	disk.unlink_at = t_unlink;
	disk.sync_fd = t_sync;
	bh_transport_register(&sim_ops);
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc > 3) {
		t_any_order(strtoull(argv[2], NULL, 0), (unsigned)strtoul(argv[3], NULL, 0));
		world_end();
		return check_done();
	}
	for (int le = 0; le < 2; le++) {
		le_now = le;
		T(t_pair(le));
		T(t_store_fails(le));
		T(t_restart_connect(le));
		T(t_returns(le, true));
		T(t_returns(le, false));
		T(t_user_disconnect(le));
		T(t_back_off(le));
		T(t_forgot(le));
		T(t_blocked(le));
		T(t_remove(le));
		T(t_cancel(le));
		T(t_not_answered(le));
		T(t_controller_goes(le));
		for (int how = 0; how < 5; how++)
			T(t_power_off_pairing(le, how));
	}
	T(t_saved_first());
	T(t_swapped_while_saving(false));
	T(t_swapped_while_saving(true));
	T(t_set_outlives_reset(0));
	T(t_set_outlives_reset(1));
	T(t_browse_while_saving());
	T(t_goodbye());
	T(t_forgot_calls());
	T(t_calls_end(true));
	T(t_calls_end(false));
	T(t_block_unbonded());
	T(t_remove_while_saving());
	T(t_visible());
	T(t_connectable());
	T(t_one_at_a_time());
	T(t_user_first());
	T(t_incoming());
	T(t_idle_stranger());
	T(t_dropped_at_once());
	T(t_second_pairing());
	T(t_le_incoming());
	T(t_window_ends());
	T(t_never_encrypts());
	T(t_channel_unencrypted());
	T(t_own_address());
	T(t_own_address_unstored());
	T(t_limits());
	T(t_other_controller());
	T(t_bad_directory());
	T(t_pin());
	T(t_private());
	T(t_identity(0x5A));
	T(t_identity(1));
	T(t_takeover(false));
	T(t_takeover(true));
	T(t_renamed());
	T(t_replay());
	T(t_same_irk());
	T(t_negative_cache());
	T(t_crypto_later());
	T(t_gatt_name());
	T(t_shutdown_busy());
	T(t_chain());
	T(t_any_order(1, BH_TEST_ORDERS));
	world_end();
	return check_done();
}
